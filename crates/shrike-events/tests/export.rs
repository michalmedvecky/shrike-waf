//! `shriked events export`: the directory layout, the manifest, chained
//! exports without overlap or gap, and failures that leave nothing behind.

mod common;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{TempDir, report, settings, tx};
use flate2::read::GzDecoder;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use shrike_events::export::{ExportOptions, export};
use shrike_events::{Event, EventStore, Filter, Label, Recorder, db_path, time};

/// Writes `n` events (ids from `first`) and moves their commit time back by
/// `ago_ms`, so the export's one-minute margin does not hide them.
fn write(path: &std::path::Path, first: u64, n: u64, ago_ms: i64) {
    let (rec, _) = Recorder::start(path, &settings());
    for i in first..first + n {
        rec.record(&tx(i, b"user=a&password=hunter2"), &report(true));
    }
    assert!(rec.flush(Duration::from_secs(10)));
    drop(rec);
    let c = Connection::open(path).unwrap();
    let lo = i64::try_from(first).unwrap();
    c.execute(
        "UPDATE events SET stored_at = ?1 WHERE CAST(substr(hex(id), 17) AS TEXT) >= printf('%016X', ?2)",
        rusqlite::params![time::now_ms() - ago_ms, lo],
    )
    .unwrap();
}

fn opts(dir: &TempDir, name: &str, since: Option<i64>, until: Option<i64>) -> ExportOptions {
    ExportOptions {
        db: db_path(&dir.0),
        out: dir.0.join(name),
        since_ms: since,
        until_ms: until,
        instance: "web-01".into(),
        shriked_version: "0.0.0".into(),
    }
}

fn lines(dir: &std::path::Path) -> Vec<Event> {
    let mut gz = GzDecoder::new(std::fs::File::open(dir.join("events.jsonl.gz")).unwrap());
    let mut text = String::new();
    gz.read_to_string(&mut text).unwrap();
    assert!(text.is_empty() || text.ends_with('\n'));
    text.lines()
        .map(|l| Event::from_json(l.as_bytes()).unwrap())
        .collect()
}

#[test]
fn layout_and_manifest() {
    let dir = TempDir::new("layout");
    let path = db_path(&dir.0);
    write(&path, 0, 1500, 300_000);
    let store = EventStore::open(&path).unwrap();
    let id = store.list(&Filter::default(), None, 1).unwrap().items[0].id;
    store.set_label(id, Label::Attack, None, &[]).unwrap();

    let o = opts(&dir, "out", None, None);
    let m = export(&o).unwrap();
    assert_eq!(m.event_count, 1500, "read in chunks of 1000");
    assert_eq!(m.format, "shrike-events");
    assert_eq!(m.format_version, 1);
    assert_eq!(m.instance, "web-01");
    assert_eq!(m.normaliser_versions, [shrike_core::NORMALISER_VERSION]);
    assert_eq!(m.redaction.placeholder, "__redacted_<n>__");

    let data = std::fs::read(o.out.join("events.jsonl.gz")).unwrap();
    assert_eq!(m.data.size_bytes, data.len() as u64);
    let hex: String = Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(m.data.sha256, hex);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(o.out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["event_count"], 1500);
    assert_eq!(manifest["data"]["file"], "events.jsonl.gz");

    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&o.out), 0o700);
    assert_eq!(mode(&o.out.join("manifest.json")), 0o600);
    assert_eq!(mode(&o.out.join("events.jsonl.gz")), 0o600);

    let events = lines(&o.out);
    assert_eq!(events.len(), 1500);
    assert_eq!(
        events.iter().filter(|e| e.label == Label::Attack).count(),
        1,
        "the label at export time"
    );
    assert!(
        events
            .iter()
            .all(|e| e.body.prefix == b"user=a&password=__redacted_7__")
    );
    // The record is exactly what the store returns for the event.
    let got = store.get(events[0].id).unwrap().unwrap().event;
    assert_eq!(got.to_json(), events[0].to_json());

    // The directory must not exist.
    let err = export(&o).unwrap_err();
    assert!(err.contains("cannot create"), "{err}");
}

#[test]
fn chained_exports_never_overlap_or_leave_gaps() {
    let dir = TempDir::new("chain");
    let path = db_path(&dir.0);
    write(&path, 0, 10, 600_000);
    let first = export(&opts(&dir, "a", None, Some(time::now_ms() - 400_000))).unwrap();
    assert_eq!(first.event_count, 10);
    // The store was idle since: `until` is its newest commit plus one, not
    // the requested time. Every later batch commits at or above that, so a
    // clock that steps back after this export cannot open a gap.
    let newest: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT max(stored_at) FROM events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(first.until, time::format_ms(newest + 1));
    // Later commits, and commits within the last minute.
    write(&path, 100, 5, 300_000);
    write(&path, 200, 3, 0);
    let until = time::parse_rfc3339(&first.until).unwrap();
    let second = export(&opts(&dir, "b", Some(until), None)).unwrap();
    assert_eq!(second.event_count, 5, "the newest 3 are within the margin");
    assert_eq!(second.since, first.until);
    let ids = |d: &str| -> Vec<u64> {
        lines(&dir.0.join(d))
            .iter()
            .map(|e| u64::from_be_bytes(e.id.to_bytes()[8..].try_into().unwrap()))
            .collect()
    };
    let (a, b) = (ids("a"), ids("b"));
    assert!(a.iter().all(|i| *i < 10));
    assert_eq!(b, [100, 101, 102, 103, 104]);

    // An `--until` in the future is clamped to a minute ago.
    let m = export(&opts(&dir, "c", None, Some(time::now_ms() + 3_600_000))).unwrap();
    assert_eq!(m.event_count, 15);

    // An empty range: no events.
    let m = export(&opts(&dir, "d", Some(time::now_ms() - 61_000), None)).unwrap();
    assert_eq!(m.event_count, 0);
    assert!(m.normaliser_versions.is_empty());
}

#[test]
fn failures_leave_nothing() {
    let dir = TempDir::new("fail");
    // No store.
    let o = opts(&dir, "out", None, None);
    let err = export(&o).unwrap_err();
    assert!(err.contains("no event store"), "{err}");
    assert!(!o.out.exists());
    // `--since` after the end of the range.
    write(&db_path(&dir.0), 0, 1, 120_000);
    let o = opts(&dir, "out", Some(time::now_ms()), None);
    assert!(export(&o).unwrap_err().contains("--since"));
    assert!(!o.out.exists());
}
