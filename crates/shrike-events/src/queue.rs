//! The bounded queue and the writer thread (contract C7 "The store").
//!
//! [`Recorder::record`] runs on the request runtime after the verdict was
//! sent. It decides whether the transaction is worth an event (C7 "When an
//! event is written"), redacts it, and hands it to the writer thread with a
//! non-blocking `try_send`. The channel holds at most [`QUEUE_EVENTS`] events
//! (and the writer one batch of up to [`BATCH_EVENTS`] more)
//! and [`QUEUE_BYTES`] bytes of records; a record counts against the bytes
//! from `try_send` until its batch is committed or dropped. When either
//! bound is reached the event is dropped and counted: the request path never
//! waits.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use shrike_core::pipeline::Report;
use shrike_core::{Action, NORMALISER_VERSION, Transaction};

use crate::redact::Redactor;
use crate::store::{OpenError, Queued, WriteError, Writer};
use crate::time;

/// The most events in the queue (C4 fixed limits).
pub const QUEUE_EVENTS: usize = 4096;
/// The most bytes of records in the queue and the writer's hands (C4).
pub const QUEUE_BYTES: usize = 64 << 20;
/// The largest batch (C4).
pub const BATCH_EVENTS: usize = 512;
/// The longest a batch waits for more events (C4).
pub const BATCH_WAIT: Duration = Duration::from_millis(100);
/// How often retention runs (C4).
pub const RETENTION_EVERY: Duration = Duration::from_secs(60);
/// Write errors are logged at most this often (C7).
const LOG_EVERY: Duration = Duration::from_secs(60);

/// The event counters (C8 `shrike_events_written_total`,
/// `shrike_events_dropped_total{reason}`).
#[derive(Debug, Default)]
pub struct Counters {
    /// Events committed to the store.
    pub written: AtomicU64,
    /// Events dropped because the queue was full (`reason="queue_full"`).
    pub dropped_queue_full: AtomicU64,
    /// Events dropped because their batch could not be written or the store
    /// is off (`reason="store_error"`).
    pub dropped_store_error: AtomicU64,
}

impl Counters {
    fn add(c: &AtomicU64, n: usize) {
        c.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// The store's settings (C4 `events.*`).
#[derive(Debug, Clone)]
pub struct Settings {
    /// `events.max_bytes`.
    pub max_bytes: u64,
    /// `events.max_age_days`.
    pub max_age_days: u32,
    /// `events.capture_body_bytes`.
    pub capture_body_bytes: usize,
    /// `events.clean_sample_ratio`.
    pub clean_sample_ratio: f64,
    /// `events.redact_names`.
    pub redact_names: Vec<String>,
    /// `events.redaction: none` (C7 product owner decision 5): nothing is
    /// redacted or withheld. Lab and honeypot instances only.
    pub redaction_off: bool,
}

enum Msg {
    Event(Box<Queued>, usize),
    /// Commit what is pending, then answer.
    Flush(SyncSender<()>),
    /// Commit what is pending, then end the writer thread.
    Stop,
}

/// How long the daemon's stop waits for the writer ([`Recorder::shutdown`]).
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// State shared by the request path and the writer thread.
#[derive(Debug, Default)]
struct Shared {
    /// Bytes of records from `try_send` until committed or dropped.
    bytes: AtomicUsize,
    /// Events handed to the writer and not yet counted (written or
    /// dropped). Whoever counts an event first claims it here, so an event
    /// is counted exactly once even when shutdown gives up on the writer.
    pending: AtomicUsize,
    /// The writer thread panicked: from then on events are counted as
    /// `store_error` without being queued.
    broken: AtomicBool,
    /// [`Recorder::shutdown`] ran: events are counted as `store_error`.
    stopped: AtomicBool,
    counters: Arc<Counters>,
    #[cfg(test)]
    fault: Fault,
}

/// Faults the unit tests inject into the writer thread.
#[cfg(test)]
#[derive(Debug, Default)]
struct Fault {
    /// Panic in the next batch.
    panic: AtomicBool,
    /// Sleep this long before each batch.
    stall_ms: AtomicU64,
}

impl Shared {
    /// Claims up to `n` pending events and counts the claimed ones in `c`;
    /// releases `size` bytes.
    fn settle(&self, n: usize, size: usize, c: &AtomicU64) {
        let prev = self
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                Some(p.saturating_sub(n))
            })
            .unwrap_or(0);
        Counters::add(c, prev.min(n));
        self.bytes.fetch_sub(size, Ordering::AcqRel);
    }
}

/// Records finished transactions as events. Cheap to call from every
/// request task; never blocks.
pub struct Recorder {
    tx: Option<SyncSender<Msg>>,
    shared: Arc<Shared>,
    counters: Arc<Counters>,
    redactor: Redactor,
    clean_sample_ratio: f64,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("off", &self.tx.is_none())
            .finish_non_exhaustive()
    }
}

thread_local! {
    static RNG: Cell<u64> = Cell::new({
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x5348_5249_4b45);
        h.finish() | 1
    });
}

/// A uniform draw in `[0, 1)` (xorshift64*, per thread): clean sampling
/// needs independence, not secrecy.
fn draw() -> f64 {
    RNG.with(|r| {
        let mut x = r.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r.set(x);
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    })
}

impl Recorder {
    /// Opens the store at `path` and starts the writer thread. When the
    /// store cannot open (a newer schema, an unusable file), the recorder is
    /// off: every event it would write is dropped and counted as
    /// `store_error`, and verdicts continue (C7). The error is returned
    /// beside it for the caller to log.
    pub fn start(path: &Path, settings: &Settings) -> (Recorder, Option<OpenError>) {
        let redactor = if settings.redaction_off {
            Redactor::off(settings.capture_body_bytes)
        } else {
            Redactor::new(&settings.redact_names, settings.capture_body_bytes)
        };
        let counters = Arc::new(Counters::default());
        let shared = Arc::new(Shared {
            counters: Arc::clone(&counters),
            ..Shared::default()
        });
        let off = |e| {
            (
                Recorder {
                    tx: None,
                    shared: Arc::clone(&shared),
                    counters: Arc::clone(&counters),
                    redactor: redactor.clone(),
                    clean_sample_ratio: settings.clean_sample_ratio,
                    writer: Mutex::new(None),
                },
                Some(e),
            )
        };
        let writer = match Writer::open(path, settings.max_bytes, settings.max_age_days) {
            Ok(w) => w,
            Err(e) => return off(e),
        };
        let (tx, rx) = mpsc::sync_channel(QUEUE_EVENTS);
        let thread = {
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("shriked-events".into())
                .spawn(move || writer_thread(writer, &rx, &shared))
        };
        let thread = match thread {
            Ok(t) => t,
            Err(e) => {
                return off(OpenError::Other(format!(
                    "cannot start the event writer thread: {e}"
                )));
            }
        };
        (
            Recorder {
                tx: Some(tx),
                shared,
                counters,
                redactor,
                clean_sample_ratio: settings.clean_sample_ratio,
                writer: Mutex::new(Some(thread)),
            },
            None,
        )
    }

    /// The counters.
    pub fn counters(&self) -> &Arc<Counters> {
        &self.counters
    }

    /// Whether the store is off: it could not open, or its writer failed.
    pub fn is_off(&self) -> bool {
        self.tx.is_none() || self.shared.broken.load(Ordering::Acquire)
    }

    /// Records a finished transaction, after its verdict was sent (C7 "When
    /// an event is written"). Never blocks.
    pub fn record(&self, tx: &Transaction, report: &Report) {
        let outcome = &report.outcome;
        let flagged = report.has_detection()
            || outcome.config.is_some()
            || matches!(outcome.action, Action::FailOpen | Action::FailClosed);
        // The draw comes first; only a picked transaction is redacted.
        let sampled = !flagged && self.clean_sample_ratio > 0.0 && draw() < self.clean_sample_ratio;
        if !flagged && !sampled {
            return;
        }
        let shared = &*self.shared;
        let sender = match &self.tx {
            Some(s)
                if !shared.broken.load(Ordering::Acquire)
                    && !shared.stopped.load(Ordering::Acquire) =>
            {
                s
            }
            _ => {
                Counters::add(&self.counters.dropped_store_error, 1);
                return;
            }
        };
        // A full byte budget drops the event before the work of redacting.
        if shared.bytes.load(Ordering::Acquire) >= QUEUE_BYTES {
            Counters::add(&self.counters.dropped_queue_full, 1);
            return;
        }
        let redacted = self.redactor.event(tx, report, sampled);
        let row = Queued::new(&redacted, NORMALISER_VERSION);
        let size = row.size();
        if shared.bytes.fetch_add(size, Ordering::AcqRel) + size > QUEUE_BYTES {
            shared.bytes.fetch_sub(size, Ordering::AcqRel);
            Counters::add(&self.counters.dropped_queue_full, 1);
            return;
        }
        shared.pending.fetch_add(1, Ordering::AcqRel);
        let lost = match sender.try_send(Msg::Event(Box::new(row), size)) {
            Ok(()) => return,
            Err(TrySendError::Full(_)) => &self.counters.dropped_queue_full,
            Err(TrySendError::Disconnected(_)) => &self.counters.dropped_store_error,
        };
        shared.settle(1, size, lost);
    }

    /// Waits until every event queued before the call is committed or
    /// dropped, at most `timeout`. For shutdown and tests; it blocks, so it
    /// is never called on the request path. Returns false on timeout.
    pub fn flush(&self, timeout: Duration) -> bool {
        let Some(sender) = &self.tx else {
            return true;
        };
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let deadline = Instant::now() + timeout;
        let mut msg = Msg::Flush(done_tx);
        loop {
            match sender.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Full(m)) if Instant::now() < deadline => {
                    msg = m;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return false,
            }
        }
        done_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

impl Recorder {
    /// Stops the writer: it commits what is queued and ends, waiting at most
    /// `timeout`. A writer still busy then (a stalled disk) is left to finish
    /// on its own, and the events it has not counted yet are counted as
    /// dropped (`store_error`) here, so a stop stays bounded. Events recorded
    /// after this are counted as `store_error`. It blocks: the daemon calls
    /// it from a blocking thread on stop, never from a runtime worker.
    /// Returns false when the writer did not finish in time.
    pub fn shutdown(&self, timeout: Duration) -> bool {
        self.shared.stopped.store(true, Ordering::Release);
        let handle = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let (Some(h), Some(sender)) = (handle, &self.tx) else {
            return true;
        };
        let deadline = Instant::now() + timeout;
        let mut sent = false;
        while !sent && !h.is_finished() && Instant::now() < deadline {
            match sender.try_send(Msg::Stop) {
                Ok(()) => sent = true,
                Err(TrySendError::Full(_)) => std::thread::sleep(Duration::from_millis(5)),
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
        while !h.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let finished = h.is_finished();
        if finished {
            let _ = h.join();
        }
        // Events queued behind the stop (or all of them, when the writer is
        // stuck) are never written: count them.
        let lost = self.shared.pending.swap(0, Ordering::AcqRel);
        Counters::add(&self.counters.dropped_store_error, lost);
        if !finished {
            tracing::error!(
                lost,
                "the event writer did not finish in time; its queued events are counted as dropped"
            );
        }
        finished
    }
}

impl Drop for Recorder {
    /// Closes the queue without waiting: the last `Arc` can be dropped on a
    /// runtime worker, which must not sleep. The writer writes what is
    /// queued and ends on its own; [`Recorder::shutdown`] is the bounded,
    /// blocking way to wait for it.
    fn drop(&mut self) {
        self.tx = None;
    }
}

/// What the writer holds that is not counted yet.
#[derive(Default)]
struct InFlight {
    events: usize,
    bytes: usize,
}

/// The writer thread: [`write_loop`], and if it panics, drop mode: what it
/// held and everything queued after is counted as `store_error` and its
/// bytes released, flushes are answered, and the error is logged once.
fn writer_thread(writer: Writer, rx: &Receiver<Msg>, shared: &Shared) {
    let mut held = InFlight::default();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        write_loop(writer, rx, shared, &mut held);
    }));
    if r.is_ok() {
        return;
    }
    shared.broken.store(true, Ordering::Release);
    shared.settle(
        held.events,
        held.bytes,
        &shared.counters.dropped_store_error,
    );
    tracing::error!(
        "the event writer failed; events are no longer stored and are counted as dropped"
    );
    while let Ok(m) = rx.recv() {
        match m {
            Msg::Event(_, size) => shared.settle(1, size, &shared.counters.dropped_store_error),
            Msg::Flush(done) => {
                let _ = done.try_send(());
            }
            Msg::Stop => break,
        }
    }
}

/// Batches of at most [`BATCH_EVENTS`] or [`BATCH_WAIT`], retention every
/// [`RETENTION_EVERY`] and when the store is full. `held` tracks the batch
/// being built and written, for [`writer_thread`] if this panics.
fn write_loop(mut writer: Writer, rx: &Receiver<Msg>, shared: &Shared, held: &mut InFlight) {
    let counters = &*shared.counters;
    let mut log = ErrorLog::default();
    let mut last_retention = Instant::now();
    let retention = |writer: &mut Writer, log: &mut ErrorLog| {
        if let Err(e) = writer.retention(time::now_ms()) {
            log.error("event retention failed", &e);
        }
    };
    retention(&mut writer, &mut log);
    let mut open = true;
    while open {
        let wait = RETENTION_EVERY.saturating_sub(last_retention.elapsed());
        let first = match rx.recv_timeout(wait) {
            Ok(m) => m,
            Err(RecvTimeoutError::Timeout) => {
                retention(&mut writer, &mut log);
                last_retention = Instant::now();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if matches!(first, Msg::Stop) {
            break;
        }
        let mut batch: Vec<Queued> = Vec::new();
        let mut flushes = Vec::new();
        let deadline = Instant::now() + BATCH_WAIT;
        let mut next = Some(first);
        loop {
            match next.take() {
                Some(Msg::Event(q, s)) => {
                    batch.push(*q);
                    held.events += 1;
                    held.bytes += s;
                }
                // A flush ends the batch at once.
                Some(Msg::Flush(done)) => {
                    flushes.push(done);
                    break;
                }
                Some(Msg::Stop) => {
                    open = false;
                    break;
                }
                None => {}
            }
            if batch.len() >= BATCH_EVENTS {
                break;
            }
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(m) => next = Some(m),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }
        #[cfg(test)]
        {
            let ms = shared.fault.stall_ms.load(Ordering::Acquire);
            if ms > 0 {
                std::thread::sleep(Duration::from_millis(ms));
            }
            if shared.fault.panic.swap(false, Ordering::AcqRel) {
                panic!("injected writer fault");
            }
        }
        if !batch.is_empty() {
            let result = match writer.insert(&batch) {
                Err(WriteError::Full) => {
                    // The cap (or the disk) is reached: make room, retry once.
                    retention(&mut writer, &mut log);
                    last_retention = Instant::now();
                    writer.insert(&batch)
                }
                r => r,
            };
            let counter = match result {
                Ok(()) => &counters.written,
                Err(e) => {
                    log.error("events were dropped: the batch could not be written", &e);
                    &counters.dropped_store_error
                }
            };
            shared.settle(held.events, held.bytes, counter);
            *held = InFlight::default();
        }
        for done in flushes {
            let _ = done.try_send(());
        }
        if last_retention.elapsed() >= RETENTION_EVERY {
            retention(&mut writer, &mut log);
            last_retention = Instant::now();
        }
    }
}

/// Logs an error at most once a minute, counting the ones it held back.
#[derive(Default)]
struct ErrorLog {
    last: Option<Instant>,
    held: u64,
}

impl ErrorLog {
    fn error(&mut self, msg: &str, e: &dyn std::fmt::Display) {
        if self.last.is_some_and(|t| t.elapsed() < LOG_EVERY) {
            self.held += 1;
            return;
        }
        tracing::error!(error = %e, suppressed = self.held, "{msg}");
        self.last = Some(Instant::now());
        self.held = 0;
    }
}

#[cfg(test)]
mod tests {
    use shrike_core::{BodyState, LocationKind};

    use super::*;
    use crate::redact::tests::{finding, report, tx};
    use crate::store::db_path;
    use crate::store::tests::TempDir;

    fn settings() -> Settings {
        Settings {
            max_bytes: 1 << 30,
            max_age_days: 7,
            capture_body_bytes: 8192,
            clean_sample_ratio: 0.0,
            redact_names: Vec::new(),
            redaction_off: false,
        }
    }

    fn record(rec: &Recorder, n: usize) {
        let t = tx("/?q=1", &[], b"", BodyState::None);
        let r = report(vec![finding(LocationKind::Query, "q", 0..1)]);
        for _ in 0..n {
            rec.record(&t, &r);
        }
    }

    fn counts(rec: &Recorder) -> (u64, u64, u64) {
        let c = rec.counters();
        (
            c.written.load(Ordering::Relaxed),
            c.dropped_queue_full.load(Ordering::Relaxed),
            c.dropped_store_error.load(Ordering::Relaxed),
        )
    }

    #[test]
    fn writer_panic_counts_every_event_and_releases_the_budget() {
        let dir = TempDir::new("panic");
        let (rec, _) = Recorder::start(&db_path(&dir.0), &settings());
        record(&rec, 3);
        assert!(rec.flush(Duration::from_secs(10)));
        rec.shared.fault.panic.store(true, Ordering::Release);
        record(&rec, 5);
        // The flush message died with the batch; the drained queue answers
        // later ones.
        let _ = rec.flush(Duration::from_secs(10));
        assert!(rec.flush(Duration::from_secs(10)));
        assert!(rec.is_off());
        record(&rec, 2);
        assert_eq!(counts(&rec), (3, 0, 7));
        assert_eq!(rec.shared.bytes.load(Ordering::Acquire), 0);
        assert_eq!(rec.shared.pending.load(Ordering::Acquire), 0);
    }

    #[test]
    fn shutdown_is_bounded_and_counts_what_is_left() {
        let dir = TempDir::new("stall");
        let (rec, _) = Recorder::start(&db_path(&dir.0), &settings());
        record(&rec, 1);
        assert!(rec.flush(Duration::from_secs(10)));
        let counters = Arc::clone(rec.counters());
        rec.shared.fault.stall_ms.store(3_000, Ordering::Release);
        record(&rec, 10);
        let start = Instant::now();
        assert!(!rec.shutdown(Duration::from_millis(300)));
        let took = start.elapsed();
        assert!(took < Duration::from_secs(2), "{took:?}");
        // Recorded after the stop: counted, never queued.
        record(&rec, 1);
        drop(rec);
        let c = |a: &AtomicU64| a.load(Ordering::Relaxed);
        assert_eq!(
            (c(&counters.written), c(&counters.dropped_store_error)),
            (1, 11)
        );
        // The detached writer finishes later and counts nothing twice.
        std::thread::sleep(Duration::from_millis(3_500));
        assert_eq!(c(&counters.written) + c(&counters.dropped_store_error), 12);
    }

    #[test]
    fn shutdown_writes_what_is_queued_and_drop_never_waits() {
        let dir = TempDir::new("stop");
        let (rec, _) = Recorder::start(&db_path(&dir.0), &settings());
        record(&rec, 20);
        assert!(rec.shutdown(SHUTDOWN_WAIT));
        assert_eq!(counts(&rec), (20, 0, 0));
        record(&rec, 1);
        assert_eq!(counts(&rec), (20, 0, 1));
        assert!(rec.shutdown(SHUTDOWN_WAIT), "a second call does nothing");

        // Dropping a recorder whose writer is stalled returns at once.
        let dir = TempDir::new("drop");
        let (rec, _) = Recorder::start(&db_path(&dir.0), &settings());
        rec.shared.fault.stall_ms.store(2_000, Ordering::Release);
        record(&rec, 1);
        let start = Instant::now();
        drop(rec);
        assert!(start.elapsed() < Duration::from_millis(100));
    }
}
