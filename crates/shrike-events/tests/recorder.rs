//! The recorder end to end: what is written, clean sampling, the bounded
//! queue that never blocks and counts every drop, a store that is off.

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{TempDir, report, settings, tx};
use rusqlite::Connection;
use shrike_core::{Action, FailureReason, Outcome};
use shrike_events::{EventStore, Filter, Recorder, db_path};

fn get(c: &std::sync::atomic::AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

#[test]
fn detections_and_fail_modes_are_written_clean_traffic_is_not() {
    let dir = TempDir::new("rules");
    let path = db_path(&dir.0);
    let (rec, err) = Recorder::start(&path, &settings());
    assert!(err.is_none());
    rec.record(&tx(1, b"user=a&password=hunter2"), &report(true));
    rec.record(&tx(2, b"a=1"), &report(false));
    let mut failed = report(false);
    failed.outcome = Outcome::new(Action::FailOpen, None, None, Some(FailureReason::Deadline));
    rec.record(&tx(3, b"a=1"), &failed);
    let mut enforced = report(false);
    enforced.outcome = Outcome::new(Action::Allow, None, Some("allowlist".into()), None);
    rec.record(&tx(4, b"a=1"), &enforced);
    assert!(rec.flush(Duration::from_secs(10)));
    assert_eq!(get(&rec.counters().written), 3);

    let store = EventStore::open(&path).unwrap();
    let page = store.list(&Filter::default(), None, 10).unwrap();
    assert_eq!(page.items.len(), 3);
    let one = page
        .items
        .iter()
        .find(|e| e.id.to_bytes()[15] == 1)
        .unwrap();
    let full = store.get(one.id).unwrap().unwrap().event;
    assert_eq!(full.body.prefix, b"user=a&password=__redacted_7__");
    assert_eq!(full.headers[1].value, None, "Cookie redacted");
    assert!(full.flags.is_empty());
    // Nothing unredacted reaches the database file.
    drop(rec);
    let raw = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{}-wal", path.display())).unwrap_or_default();
    for bytes in [raw, wal] {
        assert!(!bytes.windows(7).any(|w| w == b"hunter2"));
        assert!(!bytes.windows(7).any(|w| w == b"sid=abc"));
    }
}

#[test]
fn clean_sampling_marks_sampled() {
    let dir = TempDir::new("sample");
    let path = db_path(&dir.0);
    let mut s = settings();
    s.clean_sample_ratio = 1.0;
    let (rec, _) = Recorder::start(&path, &s);
    rec.record(&tx(1, b"a=1"), &report(false));
    rec.record(&tx(2, b"a=1"), &report(true));
    assert!(rec.flush(Duration::from_secs(10)));
    let store = EventStore::open(&path).unwrap();
    let items = store.list(&Filter::default(), None, 10).unwrap().items;
    let flags = |n: u8| {
        items
            .iter()
            .find(|e| e.id.to_bytes()[15] == n)
            .unwrap()
            .flags
            .clone()
    };
    assert_eq!(flags(1), ["sampled"]);
    assert!(flags(2).is_empty(), "flagged events never carry sampled");

    // A ratio of one half samples about half.
    let dir = TempDir::new("half");
    s.clean_sample_ratio = 0.5;
    let (rec, _) = Recorder::start(&db_path(&dir.0), &s);
    for n in 0..2000 {
        rec.record(&tx(n, b"a=1"), &report(false));
    }
    assert!(rec.flush(Duration::from_secs(10)));
    let w = get(&rec.counters().written);
    assert!((800..1200).contains(&w), "{w}");
}

/// Spec 11.2 case 8 at the recorder: a burst far beyond the queue never
/// blocks `record`, and every event is either written or counted as
/// dropped.
#[test]
fn burst_never_blocks_and_every_loss_is_counted() {
    let dir = TempDir::new("burst");
    let (rec, _) = Recorder::start(&db_path(&dir.0), &settings());
    let body = vec![b'x'; 4000];
    let n = 30_000u64;
    let mut slowest = Duration::ZERO;
    for i in 0..n {
        let t = tx(i, &body);
        let r = report(true);
        let start = Instant::now();
        rec.record(&t, &r);
        slowest = slowest.max(start.elapsed());
    }
    assert!(rec.flush(Duration::from_secs(60)));
    let c = rec.counters();
    let (w, q, s) = (
        get(&c.written),
        get(&c.dropped_queue_full),
        get(&c.dropped_store_error),
    );
    assert_eq!(w + q + s, n, "written {w}, queue_full {q}, store_error {s}");
    assert_eq!(s, 0);
    // `record` does redaction and a try_send: far below a millisecond even
    // in a debug build; a blocking send would wait for a batch commit.
    assert!(slowest < Duration::from_millis(50), "{slowest:?}");
}

#[test]
fn store_off_counts_store_errors() {
    let dir = TempDir::new("off");
    let path = db_path(&dir.0);
    drop(Recorder::start(&path, &settings()));
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 42)
        .unwrap();
    let (rec, err) = Recorder::start(&path, &settings());
    assert!(err.unwrap().to_string().contains("schema version 42"));
    assert!(rec.is_off());
    rec.record(&tx(1, b"a=1"), &report(true));
    rec.record(&tx(2, b"a=1"), &report(false));
    assert_eq!(get(&rec.counters().dropped_store_error), 1);
    assert!(rec.flush(Duration::from_secs(1)));
}

#[test]
fn write_errors_are_counted_and_the_next_batch_tries_again() {
    let dir = TempDir::new("werr");
    let path = db_path(&dir.0);
    let (rec, _) = Recorder::start(&path, &settings());
    rec.record(&tx(1, b"a=1"), &report(true));
    assert!(rec.flush(Duration::from_secs(10)));
    // Another connection holds the write lock beyond the busy timeout: the
    // batch fails and is counted.
    let blocker = Connection::open(&path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    rec.record(&tx(2, b"a=1"), &report(true));
    assert!(rec.flush(Duration::from_secs(30)));
    assert_eq!(get(&rec.counters().dropped_store_error), 1);
    blocker.execute_batch("COMMIT").unwrap();
    rec.record(&tx(3, b"a=1"), &report(true));
    assert!(rec.flush(Duration::from_secs(10)));
    assert_eq!(get(&rec.counters().written), 2);
}
