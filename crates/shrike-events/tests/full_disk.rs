//! Spec 11.2 case 8 with a real full disk (C7 "Write errors"): the store's
//! filesystem fills under load; `record` keeps its latency, every lost
//! event is counted, and writing resumes once there is room again.
//!
//! It needs a small filesystem of its own, named by
//! `SHRIKE_EVENTS_FULL_DISK_DIR` (an empty, writable directory).
//! `scripts/check events-full-disk` mounts a tmpfs for it on Linux, and CI
//! runs that step; without the variable the test reports itself skipped.

mod common;

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{report, settings, tx};
use shrike_events::{EventStore, Filter, Recorder, db_path};

/// Fills the filesystem holding `path` with a file, then frees `room`
/// bytes of it.
fn fill(path: &PathBuf, room: u64) {
    let mut f = File::create(path).unwrap();
    let chunk = vec![0u8; 64 << 10];
    loop {
        match f.write(&chunk) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::StorageFull || e.raw_os_error() == Some(28) => break,
            Err(e) => panic!("filling the disk: {e}"),
        }
    }
    let _ = f.flush();
    let len = f.metadata().unwrap().len();
    f.set_len(len.saturating_sub(room)).unwrap();
}

#[test]
fn full_disk_drops_counts_and_recovers() {
    let Some(base) = std::env::var_os("SHRIKE_EVENTS_FULL_DISK_DIR") else {
        eprintln!("skipped: set SHRIKE_EVENTS_FULL_DISK_DIR (scripts/check events-full-disk)");
        return;
    };
    let base = PathBuf::from(base);
    let state = base.join(format!("state-{}", std::process::id()));
    let filler = base.join(format!("filler-{}", std::process::id()));
    let path = db_path(&state);
    // `max_bytes` far above the filesystem: only the disk can fill.
    let (rec, err) = Recorder::start(&path, &settings());
    assert!(err.is_none(), "{err:?}");
    rec.record(&tx(0, b"a=1"), &report(true));
    assert!(rec.flush(Duration::from_secs(10)));
    fill(&filler, 256 << 10);

    let body = vec![b'x'; 4000];
    let n = 3000u64;
    let mut slowest = Duration::ZERO;
    for i in 1..=n {
        let t = tx(i, &body);
        let r = report(true);
        let start = Instant::now();
        rec.record(&t, &r);
        slowest = slowest.max(start.elapsed());
    }
    assert!(rec.flush(Duration::from_secs(60)));
    let c = rec.counters();
    let get = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let (w, q, s) = (
        get(&c.written),
        get(&c.dropped_queue_full),
        get(&c.dropped_store_error),
    );
    eprintln!("written {w}, queue_full {q}, store_error {s}, slowest record {slowest:?}");
    assert_eq!(w + q + s, n + 1, "every event is written or counted");
    assert!(s > 0, "the full disk dropped batches as store_error");
    assert!(slowest < Duration::from_millis(50), "{slowest:?}");

    // Room again: the next batches are written.
    fs::remove_file(&filler).unwrap();
    for i in 0..10 {
        rec.record(&tx(n + 1 + i, b"a=1"), &report(true));
    }
    assert!(rec.flush(Duration::from_secs(10)));
    assert_eq!(get(&c.written), w + 10);
    drop(rec);
    let store = EventStore::open(&path).unwrap();
    let page = store.list(&Filter::default(), None, 1000).unwrap();
    assert_eq!(page.items.len() as u64, (w + 10).min(1000));
    drop(store);
    let _ = fs::remove_dir_all(&state);
}
