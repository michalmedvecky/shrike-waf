//! What happens after a verdict was sent: the report goes to the event
//! store (the seam for W7) and phase `log` runs off the request path.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use shrike_core::Transaction;
use shrike_core::pipeline::{Observer, Report};
use tokio::sync::mpsc;

use crate::stats::Stats;

/// Receives every finished transaction, after its verdict was sent.
///
/// This is the seam for the event store (W7): it decides whether the
/// transaction is worth an event (spec 6.7), redacts it and hands it to its
/// writer through a bounded queue. `record` runs on the request runtime and
/// must not block; when the queue is full it drops the event and counts it.
pub trait ReportSink: Send + Sync {
    /// One finished transaction. `report.revision` is the configuration
    /// revision it ran on.
    fn record(&self, tx: &Transaction, report: &Report);
}

/// The sink until the event store exists: records nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoEvents;

impl ReportSink for NoEvents {
    fn record(&self, _: &Transaction, _: &Report) {}
}

/// How many finished transactions may wait for phase `log`. Beyond it the
/// phase is skipped for the transaction and counted (spec 6.1: every queue
/// is bounded).
pub const OBSERVER_QUEUE: usize = 4096;

/// Runs phase `log` on its own thread and runtime, so that engines may
/// block in `observe` without touching the request path (contract C1).
#[derive(Debug, Clone)]
pub struct Observers {
    tx: mpsc::Sender<(Observer, Transaction)>,
    stats: Arc<Stats>,
}

impl Observers {
    /// Starts the thread. It ends when every `Observers` handle is dropped
    /// and the queue is empty.
    pub fn start(stats: Arc<Stats>) -> std::io::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<(Observer, Transaction)>(OBSERVER_QUEUE);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        std::thread::Builder::new()
            .name("shriked-observe".into())
            .spawn(move || {
                rt.block_on(async move {
                    while let Some((observer, tx)) = rx.recv().await {
                        for config in observer.run(&tx).await {
                            tracing::warn!(config = &*config, "engine panicked in observe");
                        }
                    }
                });
            })?;
        Ok(Observers { tx, stats })
    }

    /// Queues phase `log` for a finished transaction, or drops it if the
    /// queue is full.
    pub fn submit(&self, observer: Observer, tx: Transaction) {
        if self.tx.try_send((observer, tx)).is_err() {
            self.stats.log_phase_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
