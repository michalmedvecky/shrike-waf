//! The bounded inference worker pool (spec 9.2).
//!
//! Each worker is an OS thread that owns one ONNX Runtime session (built
//! and golden-checked at build) and runs one batch at a time with one
//! thread, so inference never runs on the async runtime that serves
//! connectors and the API. Jobs wait in a queue of fixed length; when it is
//! full, a submission fails at once and the engine reports `overloaded`.
//!
//! Requests await their result on a `tokio::sync::oneshot` channel, which
//! is runtime-agnostic (contract C1). A dropped request (deadline, closed
//! connection) leaves its job to finish and its result is discarded; a
//! worker skips a job whose deadline has already passed or whose requester
//! has gone.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ort::session::Session;
use shrike_core::Histogram;
use tokio::sync::oneshot;

use crate::session;

/// Jobs that may wait per worker before the pool is full. Deep enough that
/// `overloaded` means "cannot keep up" rather than "a few requests arrived
/// together": a waiting job is bounded by its deadline (a worker skips an
/// expired one at almost no cost) and costs at most about 0.5 MB of tokens
/// (256 windows of 257 tokens; about 0.6 MB with bundle format 2's 290).
pub const QUEUE_PER_WORKER: usize = 16;

/// Why a job produced no probabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    /// The deadline passed before a worker started it.
    Deadline,
    /// Inference failed or panicked.
    Failed(String),
}

/// The probabilities of a batch (`rows * 8`), or why there are none.
pub type JobResult = Result<Vec<f32>, JobError>;

struct Job {
    tokens: Vec<i64>,
    rows: usize,
    deadline: Instant,
    reply: oneshot::Sender<JobResult>,
}

/// The pool is full: the caller reports `overloaded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

/// A running pool. Dropping it closes the queue; workers finish their
/// current job and exit (they are not joined, so a drop never blocks).
pub struct Pool {
    tx: SyncSender<Job>,
    workers: usize,
    alive: Arc<AtomicUsize>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("workers", &self.workers)
            .field("alive", &self.alive())
            .finish()
    }
}

struct Alive(Arc<AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Pool {
    /// Starts one worker per session. `duration` observes the time of every
    /// inference call, in seconds.
    pub fn start(sessions: Vec<Session>, duration: Arc<dyn Histogram>) -> std::io::Result<Pool> {
        let workers = sessions.len();
        let (tx, rx) = sync_channel::<Job>(workers * QUEUE_PER_WORKER);
        let rx = Arc::new(Mutex::new(rx));
        let alive = Arc::new(AtomicUsize::new(0));
        for (n, s) in sessions.into_iter().enumerate() {
            let rx = Arc::clone(&rx);
            let duration = Arc::clone(&duration);
            alive.fetch_add(1, Ordering::Relaxed);
            let guard = Alive(Arc::clone(&alive));
            std::thread::Builder::new()
                .name(format!("shrike-ml-{n}"))
                .spawn(move || worker(s, &rx, &*duration, guard))?;
        }
        Ok(Pool { tx, workers, alive })
    }

    /// Queues a batch. Fails at once when the queue is full.
    pub fn submit(
        &self,
        tokens: Vec<i64>,
        rows: usize,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<JobResult>, Full> {
        let (reply, rx) = oneshot::channel();
        match self.tx.try_send(Job {
            tokens,
            rows,
            deadline,
            reply,
        }) {
            Ok(()) => Ok(rx),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Err(Full),
        }
    }

    /// The number of workers started.
    pub fn workers(&self) -> usize {
        self.workers
    }

    /// The number of workers still running.
    pub fn alive(&self) -> usize {
        self.alive.load(Ordering::Relaxed)
    }
}

fn worker(mut s: Session, rx: &Mutex<Receiver<Job>>, duration: &dyn Histogram, _alive: Alive) {
    loop {
        // The lock is held only while waiting for the next job.
        let job = {
            let rx = rx.lock().unwrap_or_else(|e| e.into_inner());
            match rx.recv() {
                Ok(job) => job,
                Err(_) => return, // the pool was dropped
            }
        };
        if job.reply.is_closed() {
            continue;
        }
        if Instant::now() >= job.deadline {
            let _ = job.reply.send(Err(JobError::Deadline));
            continue;
        }
        let start = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| {
            session::run(&mut s, &job.tokens, job.rows)
        }));
        duration.observe(start.elapsed().as_secs_f64());
        let result = match result {
            Ok(Ok(p)) => Ok(p),
            Ok(Err(e)) => Err(JobError::Failed(e)),
            Err(_) => Err(JobError::Failed("inference panicked".into())),
        };
        let _ = job.reply.send(result);
    }
}
