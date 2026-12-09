//! The bounded queue and the writer thread (contract C7 "The store").
//!
//! [`Recorder::record`] runs on the request runtime after the verdict was
//! sent. It decides whether the transaction is worth an event (C7 "When an
//! event is written"), redacts it, and hands it to the writer thread with a
//! non-blocking `try_send`. The queue holds at most [`QUEUE_EVENTS`] events
//! and [`QUEUE_BYTES`] bytes of records; a record counts against the bytes
//! from `try_send` until its batch is committed or dropped. When either
//! bound is reached the event is dropped and counted: the request path never
//! waits.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
}

enum Msg {
    Event(Box<Queued>, usize),
    /// Commit what is pending, then answer.
    Flush(SyncSender<()>),
}

/// Records finished transactions as events. Cheap to call from every
/// request task; never blocks.
pub struct Recorder {
    tx: Option<SyncSender<Msg>>,
    bytes: Arc<AtomicUsize>,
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
        let redactor = Redactor::new(&settings.redact_names, settings.capture_body_bytes);
        let counters = Arc::new(Counters::default());
        let bytes = Arc::new(AtomicUsize::new(0));
        let off = |e| {
            (
                Recorder {
                    tx: None,
                    bytes: Arc::clone(&bytes),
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
            let bytes = Arc::clone(&bytes);
            let counters = Arc::clone(&counters);
            std::thread::Builder::new()
                .name("shriked-events".into())
                .spawn(move || write_loop(writer, &rx, &bytes, &counters))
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
                bytes,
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

    /// Whether the store is off (it could not open).
    pub fn is_off(&self) -> bool {
        self.tx.is_none()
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
        let Some(sender) = &self.tx else {
            Counters::add(&self.counters.dropped_store_error, 1);
            return;
        };
        // A full byte budget drops the event before the work of redacting.
        if self.bytes.load(Ordering::Relaxed) >= QUEUE_BYTES {
            Counters::add(&self.counters.dropped_queue_full, 1);
            return;
        }
        let redacted = self.redactor.event(tx, report, sampled);
        let row = Queued::new(&redacted, NORMALISER_VERSION);
        let size = row.size();
        if self.bytes.fetch_add(size, Ordering::Relaxed) + size > QUEUE_BYTES {
            self.bytes.fetch_sub(size, Ordering::Relaxed);
            Counters::add(&self.counters.dropped_queue_full, 1);
            return;
        }
        match sender.try_send(Msg::Event(Box::new(row), size)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.bytes.fetch_sub(size, Ordering::Relaxed);
                Counters::add(&self.counters.dropped_queue_full, 1);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.bytes.fetch_sub(size, Ordering::Relaxed);
                Counters::add(&self.counters.dropped_store_error, 1);
            }
        }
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

impl Drop for Recorder {
    fn drop(&mut self) {
        // Closing the queue ends the writer once it has written what is
        // queued.
        self.tx = None;
        let handle = self
            .writer
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

/// The writer thread: batches of at most [`BATCH_EVENTS`] or
/// [`BATCH_WAIT`], retention every [`RETENTION_EVERY`] and when the store is
/// full.
fn write_loop(mut writer: Writer, rx: &Receiver<Msg>, bytes: &AtomicUsize, counters: &Counters) {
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
        let mut batch: Vec<Queued> = Vec::new();
        let mut size = 0usize;
        let mut flushes = Vec::new();
        let deadline = Instant::now() + BATCH_WAIT;
        let mut next = Some(first);
        loop {
            match next.take() {
                Some(Msg::Event(q, s)) => {
                    batch.push(*q);
                    size += s;
                }
                // A flush ends the batch at once.
                Some(Msg::Flush(done)) => {
                    flushes.push(done);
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
            match result {
                Ok(()) => Counters::add(&counters.written, batch.len()),
                Err(e) => {
                    Counters::add(&counters.dropped_store_error, batch.len());
                    log.error("events were dropped: the batch could not be written", &e);
                }
            }
            bytes.fetch_sub(size, Ordering::Relaxed);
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
