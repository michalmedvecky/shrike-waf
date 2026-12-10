//! The inference worker pool (spec 9.2) with fixture sessions: a full queue
//! refuses at once, jobs past their deadline are skipped, and inference
//! time is observed.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine_ml::bundle;
use engine_ml::pool::{Full, JobError, Pool, QUEUE_PER_WORKER};
use shrike_core::Histogram;
use shrike_core::window::SEQUENCE_LENGTH;

#[derive(Default)]
struct Durations(Mutex<Vec<f64>>);

impl Histogram for Durations {
    fn observe(&self, v: f64) {
        self.0.lock().unwrap().push(v);
    }
}

fn pool(workers: usize) -> (Pool, Arc<Durations>) {
    let bytes = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/model-bundle/valid/tiny.swm"),
    )
    .unwrap();
    let loaded = bundle::load(&bytes, workers).unwrap();
    let d = Arc::new(Durations::default());
    let p = Pool::start(loaded.sessions, Arc::clone(&d) as Arc<dyn Histogram>).unwrap();
    (p, d)
}

/// A batch of `rows` padding windows with the query class token.
fn batch(rows: usize) -> Vec<i64> {
    let mut row = vec![0i64; SEQUENCE_LENGTH];
    row[0] = 257;
    row.repeat(rows)
}

#[tokio::test]
async fn a_full_queue_refuses_at_once() {
    let (p, durations) = pool(1);
    assert_eq!((p.workers(), p.alive()), (1, 1));
    let deadline = Instant::now() + Duration::from_secs(60);
    // Batches of 512 windows take the single worker about a millisecond
    // each; they are built before the loop, so the submissions take
    // microseconds and the queue fills.
    let n = 4 + QUEUE_PER_WORKER * 3;
    let batches: Vec<Vec<i64>> = (0..n).map(|_| batch(512)).collect();
    let mut accepted = Vec::new();
    let mut refused = 0;
    let start = Instant::now();
    for b in batches {
        match p.submit(b, 512, deadline) {
            Ok(rx) => accepted.push(rx),
            Err(Full) => refused += 1,
        }
    }
    // Generous: it catches a blocking submit, it does not measure speed.
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "submit never blocks"
    );
    // Whatever the scheduling: at most one batch running, a full queue,
    // and the batches finished meanwhile.
    let finished = durations.0.lock().unwrap().len();
    assert!(
        accepted.len() <= 1 + QUEUE_PER_WORKER + finished,
        "{} accepted, {finished} finished",
        accepted.len()
    );
    assert!(refused > 0, "the queue never filled");
    for rx in accepted {
        let probs = rx.await.unwrap().unwrap();
        assert_eq!(probs.len(), 512 * 8);
    }
    // Drained: it accepts again.
    let rx = p.submit(batch(1), 1, deadline).unwrap();
    assert_eq!(rx.await.unwrap().unwrap().len(), 8);
}

#[tokio::test]
async fn expired_jobs_are_skipped() {
    let (p, durations) = pool(1);
    let rx = p
        .submit(batch(1), 1, Instant::now() - Duration::from_millis(1))
        .unwrap();
    assert_eq!(rx.await.unwrap(), Err(JobError::Deadline));
    assert!(durations.0.lock().unwrap().is_empty(), "no inference ran");
}

#[tokio::test]
async fn a_failed_batch_is_an_error_not_a_dead_worker() {
    let (p, _) = pool(2);
    let deadline = Instant::now() + Duration::from_secs(60);
    // Token 999 is outside the embedding: ONNX Runtime refuses the Gather.
    let mut bad = batch(1);
    bad[5] = 999;
    let rx = p.submit(bad, 1, deadline).unwrap();
    assert!(matches!(rx.await.unwrap(), Err(JobError::Failed(_))));
    let rx = p.submit(batch(2), 2, deadline).unwrap();
    assert_eq!(rx.await.unwrap().unwrap().len(), 16);
    assert_eq!(p.alive(), 2);
}

/// Measures the inference time of the fixture model, one batch per request
/// as the engine sends it. Run with `--nocapture` to see the numbers; the
/// assertion only guards against a gross regression.
#[tokio::test]
async fn fixture_inference_time() {
    let (p, durations) = pool(1);
    let deadline = Instant::now() + Duration::from_secs(60);
    for rows in [1usize, 8, 32] {
        durations.0.lock().unwrap().clear();
        for _ in 0..50 {
            p.submit(batch(rows), rows, deadline)
                .unwrap()
                .await
                .unwrap()
                .unwrap();
        }
        let mut d = durations.0.lock().unwrap().clone();
        d.sort_by(f64::total_cmp);
        let (p50, p99) = (d[d.len() / 2], d[d.len() * 99 / 100]);
        eprintln!(
            "{rows:>2} windows per batch: p50 {:.1} us, p99 {:.1} us",
            p50 * 1e6,
            p99 * 1e6
        );
        assert!(p50 < 0.1, "{rows} rows took {p50} s");
    }
}
