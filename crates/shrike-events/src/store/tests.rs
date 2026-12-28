//! Store tests: schema, permissions, filters, cursor, summary, labels,
//! retention, the size cap, corrupt and too-new databases.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use shrike_core::{BodyState, LocationKind, Mode, NORMALISER_VERSION, TransactionId};

use super::*;
use crate::redact::Redactor;
use crate::redact::tests::{finding, report, tx};

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "shrike-events-{name}-{}-{}",
            std::process::id(),
            time::now_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A row for event `n` at `time_ms`, from path `/p{n % 3}`.
pub(crate) fn row(n: u8, time_ms: i64, client: &str, sqli: bool) -> Queued {
    let mut id = [0u8; 16];
    id[..6].copy_from_slice(&time_ms.to_be_bytes()[2..]);
    id[15] = n;
    let target = format!("/p{}?q=1", n % 3);
    let t = tx(&target, &[("Host", "x")], b"", BodyState::None);
    let mut rep = report(if sqli {
        vec![finding(LocationKind::Query, "q", 0..1)]
    } else {
        vec![]
    });
    rep.site = Arc::from(if n.is_multiple_of(2) {
        "default"
    } else {
        "shop"
    });
    let mut r = Redactor::new(&[], 8192).event(&t, &rep, false);
    r.event.id = TransactionId::from_bytes(id);
    r.event.time_ms = time_ms;
    r.event.client = Some(std::net::SocketAddr::new(client.parse().unwrap(), 1000));
    Queued::new(&r, NORMALISER_VERSION)
}

fn open(dir: &TempDir, max_bytes: u64) -> (Writer, EventStore) {
    let path = db_path(&dir.0);
    let w = Writer::open(&path, max_bytes, 7).unwrap();
    let s = EventStore::open(&path).unwrap();
    (w, s)
}

fn ids(page: &EventPage) -> Vec<u8> {
    page.items.iter().map(|e| e.id.to_bytes()[15]).collect()
}

#[test]
fn creates_private_files() {
    let dir = TempDir::new("perm");
    let (mut w, _) = open(&dir, 1 << 30);
    w.insert(&[row(1, 1000, "203.0.113.7", true)]).unwrap();
    let path = db_path(&dir.0);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    assert_eq!(mode(&wal), 0o600, "the WAL takes the database's mode");
}

#[test]
fn list_filters_and_cursor() {
    let dir = TempDir::new("list");
    let (mut w, s) = open(&dir, 1 << 30);
    let rows: Vec<Queued> = (0..10)
        .map(|n| {
            let client = if n < 5 { "203.0.113.7" } else { "2001:db8::1" };
            row(n, 1_000 + i64::from(n) * 10, client, n % 2 == 0)
        })
        .collect();
    w.insert(&rows).unwrap();

    let all = s.list(&Filter::default(), None, 100).unwrap();
    assert_eq!(ids(&all), [9, 8, 7, 6, 5, 4, 3, 2, 1, 0], "newest first");
    assert!(all.next_cursor.is_none());

    // Pages of 3 follow the cursor to the end.
    let f = Filter::default();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let p = s.list(&f, cursor.as_deref(), 3).unwrap();
        seen.extend(ids(&p));
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

    // A cursor is valid only with its filters.
    let p = s.list(&f, None, 3).unwrap();
    let site = Filter {
        site: Some("shop".into()),
        ..Filter::default()
    };
    assert!(matches!(
        s.list(&site, p.next_cursor.as_deref(), 3),
        Err(StoreError::BadCursor)
    ));
    assert!(matches!(
        s.list(&f, Some("garbage"), 3),
        Err(StoreError::BadCursor)
    ));

    let check =
        |f: Filter, want: &[u8]| assert_eq!(ids(&s.list(&f, None, 100).unwrap()), want, "{f:?}");
    check(site.clone(), &[9, 7, 5, 3, 1]);
    check(
        Filter {
            since_ms: Some(1_030),
            until_ms: Some(1_060),
            ..Filter::default()
        },
        &[5, 4, 3],
    );
    check(
        Filter {
            reason: Some("ml.sqli".into()),
            ..Filter::default()
        },
        &[8, 6, 4, 2, 0],
    );
    check(
        Filter {
            engine: Some("ml".into()),
            ..Filter::default()
        },
        &[9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    );
    check(
        Filter {
            engine: Some("m".into()),
            ..Filter::default()
        },
        &[],
    );
    check(
        Filter {
            min_score: Some(0.9),
            ..Filter::default()
        },
        &[9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    );
    check(
        Filter {
            min_score: Some(0.95),
            ..Filter::default()
        },
        &[],
    );
    check(
        Filter {
            client: ClientFilter::parse("203.0.113.0/24"),
            ..Filter::default()
        },
        &[4, 3, 2, 1, 0],
    );
    check(
        Filter {
            client: ClientFilter::parse("2001:db8::/32"),
            ..Filter::default()
        },
        &[9, 8, 7, 6, 5],
    );
    check(
        Filter {
            client: ClientFilter::parse("203.0.113.8"),
            ..Filter::default()
        },
        &[],
    );
    check(
        Filter {
            path: Some(b"/p1".to_vec()),
            ..Filter::default()
        },
        &[7, 4, 1],
    );
    check(
        Filter {
            action: Some(Action::Block),
            ..Filter::default()
        },
        &[],
    );
    check(
        Filter {
            label: Some(Label::None),
            ..Filter::default()
        },
        &[9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    );
}

#[test]
fn client_filter_parsing() {
    assert!(ClientFilter::parse("10.0.0.0/8").is_some());
    assert!(ClientFilter::parse("::/0").is_some());
    for bad in ["10.0.0.0/33", "x", "10.0.0.0/", "::1/129"] {
        assert!(ClientFilter::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn summary_groups() {
    let dir = TempDir::new("summary");
    let (mut w, s) = open(&dir, 1 << 30);
    let rows: Vec<Queued> = (0..9)
        .map(|n| row(n, 1_000 + i64::from(n), "203.0.113.7", n < 4))
        .collect();
    w.insert(&rows).unwrap();
    let sum = s.summary(GroupBy::Path, &Filter::default(), 2).unwrap();
    assert_eq!(sum.total, 9);
    assert_eq!(sum.groups.len(), 2);
    assert_eq!(
        sum.groups.iter().map(|g| g.count).sum::<u64>() + sum.other_count,
        9
    );
    let sum = s.summary(GroupBy::Reason, &Filter::default(), 10).unwrap();
    assert_eq!(
        sum.groups,
        [
            Group {
                key: Vec::new(),
                field: None,
                count: 5,
                clients: 1,
            },
            Group {
                key: b"ml.sqli".to_vec(),
                field: None,
                count: 4,
                clients: 1,
            }
        ]
    );
    let sum = s.summary(GroupBy::Site, &Filter::default(), 10).unwrap();
    assert_eq!(sum.groups[0].key, b"default");
    let sum = s.summary(GroupBy::Client, &Filter::default(), 10).unwrap();
    assert_eq!(sum.groups[0].key, b"203.0.113.7");
}

#[test]
fn labels_and_etags() {
    let dir = TempDir::new("label");
    let (mut w, s) = open(&dir, 1 << 30);
    w.insert(&[row(1, 1000, "203.0.113.7", true)]).unwrap();
    let id = s.list(&Filter::default(), None, 1).unwrap().items[0].id;
    let got = s.get(id).unwrap().unwrap();
    assert_eq!(got.event.label, Label::None);
    assert_eq!(got.decoded_path, b"/p1");
    assert_eq!(got.normaliser_version, NORMALISER_VERSION);
    let e0 = got.etag;

    assert!(matches!(
        s.set_label(id, Label::Legit, Some("\"other\""), &[]),
        Err(LabelError::PreconditionFailed)
    ));
    let exc = [LabelException {
        name: "event-x-query-1".into(),
        etag: "\"abc\"".into(),
    }];
    let e1 = s.set_label(id, Label::Legit, Some(&e0), &exc).unwrap();
    assert_ne!(e0, e1);
    let got = s.get(id).unwrap().unwrap();
    assert_eq!(
        (got.event.label, got.etag.clone()),
        (Label::Legit, e1.clone())
    );
    assert_eq!(got.label_exceptions, exc);
    // The same label again: same ETag, bookkeeping replaced.
    let e2 = s.set_label(id, Label::Legit, Some("*"), &[]).unwrap();
    assert_eq!(e1, e2);
    assert!(s.label_exceptions(id).unwrap().is_empty());
    let missing = TransactionId::from_bytes([9; 16]);
    assert!(matches!(
        s.set_label(missing, Label::Attack, None, &[]),
        Err(LabelError::NotFound)
    ));
    assert!(s.get(missing).unwrap().is_none());
    // Lists show the current label.
    assert_eq!(
        s.list(&Filter::default(), None, 1).unwrap().items[0].label,
        Label::Legit
    );
}

#[test]
fn retention_by_age_and_label() {
    let dir = TempDir::new("age");
    let (mut w, s) = open(&dir, 1 << 30);
    let day = 86_400_000;
    let now = 100 * day;
    w.insert(&[
        row(1, now - 8 * day, "203.0.113.7", true), // unlabelled, too old
        row(2, now - 8 * day, "203.0.113.7", true), // labelled: kept 14 days
        row(3, now - 15 * day, "203.0.113.7", true), // labelled, too old
        row(4, now - day, "203.0.113.7", true),
    ])
    .unwrap();
    for n in [2u8, 3] {
        let id = s
            .list(&Filter::default(), None, 10)
            .unwrap()
            .items
            .iter()
            .find(|e| e.id.to_bytes()[15] == n)
            .unwrap()
            .id;
        s.set_label(
            id,
            Label::Attack,
            None,
            &[LabelException {
                name: format!("e{n}"),
                etag: "\"t\"".into(),
            }],
        )
        .unwrap();
    }
    assert_eq!(w.retention(now).unwrap(), 2);
    assert_eq!(ids(&s.list(&Filter::default(), None, 10).unwrap()), [4, 2]);
    // Label bookkeeping went with its event.
    let n: i64 = s
        .conn()
        .query_row("SELECT count(*) FROM label_exceptions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
}

/// A row with a large body prefix, to fill the store quickly.
fn big_row(n: u32, time_ms: i64) -> Queued {
    let mut q = row(0, time_ms, "203.0.113.7", true);
    q.id[12..].copy_from_slice(&n.to_be_bytes());
    q.record = {
        let mut e = Event::from_json(&q.record).unwrap();
        e.body.prefix = vec![b'x'; 8192];
        e.to_json()
    };
    q
}

#[test]
fn size_cap_and_retention_down_to_ninety_percent() {
    let dir = TempDir::new("size");
    let max = 1u64 << 20;
    let (mut w, s) = open(&dir, max);
    let mut n = 0u32;
    let mut full = false;
    for _ in 0..200 {
        let batch: Vec<Queued> = (0..8)
            .map(|_| {
                n += 1;
                big_row(n, 1_000 + i64::from(n))
            })
            .collect();
        match w.insert(&batch) {
            Ok(()) => {}
            Err(WriteError::Full) => {
                full = true;
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert!(full, "max_page_count caps the file");
    assert!(w.bytes_in_use().unwrap() <= max);
    let file = fs::metadata(db_path(&dir.0)).unwrap().len();
    assert!(file <= max, "file {file}");
    let deleted = w.retention(i64::MAX / 4).unwrap();
    assert!(deleted > 0);
    // Age retention deleted everything here (time far in the future); fill
    // again and check the 90 % rule with a current time.
    let now = 10_000;
    loop {
        n += 1;
        if w.insert(&[big_row(n, 1_000 + i64::from(n) % 100)]).is_err() {
            break;
        }
    }
    let before = s.list(&Filter::default(), None, 1000).unwrap().items.len();
    w.retention(now).unwrap();
    assert!(w.bytes_in_use().unwrap() <= max / 10 * 9);
    let after = s.list(&Filter::default(), None, 1000).unwrap().items.len();
    assert!(after < before && after > 0, "{before} -> {after}");
    // Room again.
    w.insert(&[big_row(n + 1, 1_000)]).unwrap();
}

#[test]
fn stored_at_always_increases() {
    let dir = TempDir::new("stored");
    let (mut w, s) = open(&dir, 1 << 30);
    // The clock is behind the last batch (it stepped back): the next batch
    // still commits above it.
    let ahead = time::now_ms() + 3_600_000;
    w.last_stored_at = ahead;
    w.insert(&[row(1, 1, "203.0.113.7", true)]).unwrap();
    let t: i64 = s
        .conn()
        .query_row("SELECT stored_at FROM events", [], |r| r.get(0))
        .unwrap();
    assert_eq!((t, w.last_stored_at), (ahead + 1, ahead + 1));
    assert_eq!(s.newest_stored_at().unwrap(), Some(ahead + 1));
    // Reopening reads the last value back.
    drop(w);
    let w = Writer::open(&db_path(&dir.0), 1 << 30, 7).unwrap();
    assert_eq!(w.last_stored_at, t);
}

#[test]
fn too_new_schema_is_left_alone() {
    let dir = TempDir::new("new");
    let path = db_path(&dir.0);
    drop(Writer::open(&path, 1 << 30, 7).unwrap());
    let c = Connection::open(&path).unwrap();
    c.pragma_update(None, "user_version", 99).unwrap();
    c.pragma_update(None, "journal_mode", "DELETE").unwrap();
    drop(c);
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        Writer::open(&path, 1 << 30, 7),
        Err(OpenError::TooNew(99))
    ));
    let c = Connection::open(&path).unwrap();
    let v: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 99, "untouched");
    drop(c);
    assert_eq!(fs::read(&path).unwrap(), before, "not even checkpointed");
    assert!(corrupt_files(&path).is_empty(), "not moved aside");
}

#[test]
fn an_unreadable_file_is_an_open_error_not_corruption() {
    let dir = TempDir::new("perm-err");
    let path = db_path(&dir.0);
    drop(Writer::open(&path, 1 << 30, 7).unwrap());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&path).is_ok() {
        // Running as root: permissions do not stop it.
        return;
    }
    let err = Writer::open(&path, 1 << 30, 7).unwrap_err();
    assert!(matches!(err, OpenError::Other(_)), "{err}");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(corrupt_files(&path).is_empty(), "left in place");
    Writer::open(&path, 1 << 30, 7).unwrap();
}

#[test]
fn at_most_one_corrupt_file_is_kept_and_counts_against_the_cap() {
    let dir = TempDir::new("corrupt-one");
    let path = db_path(&dir.0);
    let junk = vec![b'j'; 200_000];
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for _ in 0..2 {
        fs::write(&path, &junk).unwrap();
        drop(Writer::open(&path, 4 << 20, 7).unwrap());
        // Distinct names (the time has millisecond precision).
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let kept = corrupt_files(&path);
    assert_eq!(kept.len(), 1, "{kept:?}");
    let w = Writer::open(&path, 4 << 20, 7).unwrap();
    assert_eq!(w.cap, (4 << 20) - 200_000);
    // Older than the labelled events' age bound: retention deletes it and
    // the store gets its room back.
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(15 * 86_400);
    fs::File::options()
        .write(true)
        .open(&kept[0])
        .unwrap()
        .set_modified(old)
        .unwrap();
    let mut w = w;
    w.retention(time::now_ms()).unwrap();
    assert_eq!(w.cap, 4 << 20);
    assert!(corrupt_files(&path).is_empty());

    // A corrupt file larger than half the cap is not kept.
    fs::write(&path, vec![b'j'; 3 << 20]).unwrap();
    let w = Writer::open(&path, 4 << 20, 7).unwrap();
    assert_eq!(w.cap, 4 << 20);
    assert!(corrupt_files(&path).is_empty());
}

#[test]
fn corrupt_database_is_moved_aside() {
    let dir = TempDir::new("corrupt");
    let path = db_path(&dir.0);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        b"this is not a database, just junk bytes that fill a page",
    )
    .unwrap();
    let mut w = Writer::open(&path, 1 << 30, 7).unwrap();
    w.insert(&[row(1, 1, "203.0.113.7", true)]).unwrap();
    let names: Vec<String> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n.starts_with("events.db.corrupt-")),
        "{names:?}"
    );
}

#[test]
fn cursor_keeps_the_window_of_its_first_page() {
    let dir = TempDir::new("window");
    let (mut w, s) = open(&dir, 1 << 30);
    let rows: Vec<Queued> = (0..6)
        .map(|n| row(n, 1_000 + i64::from(n) * 10, "203.0.113.7", true))
        .collect();
    w.insert(&rows).unwrap();
    // `since=…` as sent, resolved to 1_010 on the first page.
    let first = Filter {
        since_ms: Some(1_010),
        ..Filter::default()
    };
    let p = s
        .list_page(&first, "since=1h", None, 2, PAGE_BUDGET)
        .unwrap();
    assert_eq!(ids(&p), [5, 4]);
    // Later pages resolve the same parameter to another time; the cursor's
    // window wins, so the pages neither fail nor shift.
    let later = Filter {
        since_ms: Some(1_045),
        ..Filter::default()
    };
    let p = s
        .list_page(&later, "since=1h", p.next_cursor.as_deref(), 2, PAGE_BUDGET)
        .unwrap();
    assert_eq!(ids(&p), [3, 2]);
    let p = s
        .list_page(&later, "since=1h", p.next_cursor.as_deref(), 2, PAGE_BUDGET)
        .unwrap();
    assert_eq!(ids(&p), [1]);
    assert!(p.next_cursor.is_none());
    // Other filters as sent: refused.
    let p = s
        .list_page(&first, "since=1h", None, 2, PAGE_BUDGET)
        .unwrap();
    assert!(matches!(
        s.list_page(&first, "since=2h", p.next_cursor.as_deref(), 2, PAGE_BUDGET),
        Err(StoreError::BadCursor)
    ));
}

#[test]
fn pages_end_at_the_memory_budget() {
    let dir = TempDir::new("budget");
    let (mut w, s) = open(&dir, 1 << 30);
    let rows: Vec<Queued> = (0..5)
        .map(|n| row(n, 1_000 + i64::from(n), "203.0.113.7", true))
        .collect();
    w.insert(&rows).unwrap();
    let one = s.list(&Filter::default(), None, 1).unwrap().items[0]
        .to_list_item_json()
        .len();
    // A budget of two items and a bit: pages of three (the item that
    // passes the budget is the last one).
    let f = Filter::default();
    let mut seen = Vec::new();
    let mut sizes = Vec::new();
    let mut cursor = None;
    loop {
        let p = s
            .list_page(&f, "", cursor.as_deref(), 1000, 2 * one + 1)
            .unwrap();
        sizes.push(p.items.len());
        seen.extend(ids(&p));
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, [4, 3, 2, 1, 0]);
    assert_eq!(sizes, [3, 2]);
    // A budget smaller than one item still makes progress.
    let p = s.list_page(&f, "", None, 1000, 1).unwrap();
    assert_eq!((p.items.len(), p.next_cursor.is_some()), (1, true));
}

#[test]
fn list_items_are_read_without_headers_and_body() {
    let dir = TempDir::new("noheaders");
    let (mut w, s) = open(&dir, 1 << 30);
    w.insert(&[row(1, 1_000, "203.0.113.7", true)]).unwrap();
    let listed = s.list(&Filter::default(), None, 1).unwrap().items[0].clone();
    let full = s.get(listed.id).unwrap().unwrap().event;
    assert!(!full.headers.is_empty());
    assert!(listed.headers.is_empty());
    assert_eq!(listed.to_list_item_json(), full.to_list_item_json());
}

/// One engine decision for [`flagged_row`]: config, mode, verdict, and
/// findings as (kind, name, class, score).
type Dec<'a> = (
    &'a str,
    Mode,
    Verdict,
    Vec<(LocationKind, &'a [u8], &'a str, f64)>,
);

/// A row with the given decisions at `/f{n % 2}`, from `client`. The
/// `would_block` flag follows the decisions, as the pipeline sets it.
fn flagged_row(n: u8, client: Option<&str>, decisions: Vec<Dec<'_>>, sampled: bool) -> Queued {
    use shrike_core::pipeline::EngineRecord;
    use shrike_core::{Decision, FieldRef, Finding, Phase, Reason, Score};
    let mut id = [0u8; 16];
    id[5] = 9;
    id[15] = n;
    let t = tx(
        &format!("/f{}?q=1", n % 2),
        &[("Host", "x")],
        b"",
        BodyState::None,
    );
    let mut rep = report(vec![]);
    rep.would_block = decisions
        .iter()
        .any(|d| d.1 == Mode::Detect && d.2 == Verdict::Block);
    rep.records = decisions
        .into_iter()
        .map(|(config, mode, verdict, findings)| {
            let mut d = Decision::new(
                verdict,
                Score::new(0.5).unwrap(),
                Reason::from_static("ml.sqli"),
                "",
            );
            d.findings = findings
                .into_iter()
                .map(|(kind, name, class, score)| {
                    Finding::new(
                        FieldRef::new(kind, name.to_vec()).unwrap(),
                        if class == "budget" {
                            Finding::BUDGET_CLASS
                        } else {
                            "sqli"
                        },
                        Score::new(score).unwrap(),
                        0..1,
                    )
                    .unwrap()
                })
                .collect();
            EngineRecord {
                config: Arc::from(config),
                engine: "ml",
                mode,
                phase: Phase::RequestBody,
                duration: std::time::Duration::from_micros(10),
                decision: Some(d),
                failure: None,
            }
        })
        .collect();
    let mut r = Redactor::new(&[], 8192).event(&t, &rep, sampled);
    r.event.id = TransactionId::from_bytes(id);
    r.event.time_ms = 5_000 + i64::from(n);
    r.event.client = client.map(|c| std::net::SocketAddr::new(c.parse().unwrap(), 1000));
    Queued::new(&r, NORMALISER_VERSION)
}

#[test]
fn flag_config_field_and_clients() {
    use LocationKind::{Cookie, Header, Query};
    use Mode::{Block, Detect};
    use Verdict::{Block as B, Pass};
    let dir = TempDir::new("fields");
    let (mut w, s) = open(&dir, 1 << 30);
    let a = "203.0.113.1";
    let b = "203.0.113.2";
    let rows = vec![
        // 0: a would-block of ml-a on q; ml-b passes.
        flagged_row(
            0,
            Some(a),
            vec![
                (
                    "ml-a",
                    Detect,
                    B,
                    vec![(Query, b"q", "sqli", 0.9), (Cookie, b"s", "sqli", 0.5)],
                ),
                ("ml-b", Detect, Pass, vec![]),
            ],
            false,
        ),
        // 1: a would-block of ml-b only; ml-a's header (any case) scores
        // highest.
        flagged_row(
            1,
            Some(b),
            vec![
                (
                    "ml-a",
                    Detect,
                    Pass,
                    vec![(Header, b"X-Token", "sqli", 0.95)],
                ),
                ("ml-b", Detect, B, vec![(Cookie, b"s", "sqli", 0.8)]),
            ],
            false,
        ),
        // 2: ml-a blocks in block mode (no would_block); a budget finding
        // scores higher but is not a detection.
        flagged_row(
            2,
            Some(a),
            vec![(
                "ml-a",
                Block,
                B,
                vec![
                    (Query, b"big", "budget", 1.0),
                    (Header, b"x-token", "sqli", 0.7),
                ],
            )],
            true,
        ),
        // 3: no findings, no client; a non-UTF-8 name on ml-b.
        flagged_row(3, None, vec![("ml-a", Detect, Pass, vec![])], false),
        flagged_row(
            4,
            Some(b),
            vec![("ml-b", Detect, B, vec![(Query, b"\xff", "sqli", 0.9)])],
            false,
        ),
    ];
    w.insert(&rows).unwrap();
    let ids = |f: Filter| -> Vec<u8> { ids(&s.list(&f, None, 100).unwrap()) };
    let f = |flag: Option<&str>, config: Option<&str>| Filter {
        flag: flag.map(str::to_owned),
        config: config.map(str::to_owned),
        ..Filter::default()
    };
    assert_eq!(ids(f(Some("would_block"), None)), [4, 1, 0]);
    assert_eq!(ids(f(Some("sampled"), None)), [2]);
    assert_eq!(ids(f(Some("unredacted"), None)), Vec::<u8>::new());
    assert_eq!(ids(f(None, Some("ml-b"))), [4, 1, 0]);
    assert_eq!(ids(f(None, Some("ml-a"))), [3, 2, 1, 0]);
    assert_eq!(ids(f(None, Some("ml"))), Vec::<u8>::new(), "exact names");
    // With a config, would_block is that config's own detect-mode block.
    assert_eq!(ids(f(Some("would_block"), Some("ml-a"))), [0]);
    assert_eq!(ids(f(Some("would_block"), Some("ml-b"))), [4, 1]);
    assert_eq!(ids(f(Some("sampled"), Some("ml-b"))), Vec::<u8>::new());

    let field = |kind: &str, name: &[u8]| {
        Some(GroupField {
            kind: kind.into(),
            name: name.to_vec(),
        })
    };
    let g = |key: &[u8], field: Option<GroupField>, count: u64, clients: u64| Group {
        key: key.to_vec(),
        field,
        count,
        clients,
    };
    let sum = s.summary(GroupBy::Field, &Filter::default(), 10).unwrap();
    assert_eq!(sum.total, 5);
    assert_eq!(
        sum.groups,
        [
            // Header names fold to lower case: events 1 and 2.
            g(b"", field("header", b"x-token"), 2, 2),
            g(b"", None, 1, 0),
            g(b"", field("query", b"q"), 1, 1),
            g(b"", field("query", b"\xff"), 1, 1),
        ]
    );
    // With a config, only its findings: event 1 is ml-b's cookie. Ties
    // sort by key (the field's JSON text), a missing field first.
    let sum = s
        .summary(GroupBy::Field, &f(None, Some("ml-b")), 10)
        .unwrap();
    assert_eq!(
        sum.groups,
        [
            g(b"", None, 1, 1),
            g(b"", field("cookie", b"s"), 1, 1),
            g(b"", field("query", b"\xff"), 1, 1),
        ]
    );
    let sum = s
        .summary(GroupBy::PathField, &f(Some("would_block"), None), 2)
        .unwrap();
    assert_eq!(sum.total, 3);
    assert_eq!(
        sum.groups,
        [
            g(b"/f0", field("query", b"q"), 1, 1),
            g(b"/f0", field("query", b"\xff"), 1, 1),
        ]
    );
    assert_eq!(sum.other_count, 1);
    // Distinct clients in every dimension; events without one add none.
    let sum = s.summary(GroupBy::Site, &Filter::default(), 10).unwrap();
    assert_eq!(sum.groups, [g(b"default", None, 5, 2)]);
    let sum = s.summary(GroupBy::Path, &Filter::default(), 10).unwrap();
    assert_eq!(sum.groups, [g(b"/f0", None, 3, 2), g(b"/f1", None, 2, 1)]);
}

#[test]
fn long_reads_count_every_row() {
    let dir = TempDir::new("chunks");
    let (mut w, s) = open(&dir, 1 << 30);
    let n: usize = 2007;
    let rows: Vec<Queued> = (0..n)
        .map(|i| row((i % 256) as u8, 1_000 + i as i64, "203.0.113.7", i % 3 == 0))
        .collect();
    w.insert(&rows).unwrap();
    let sum = s.summary(GroupBy::Path, &Filter::default(), 10).unwrap();
    assert_eq!(sum.total, n as u64);
    assert_eq!(sum.groups.iter().map(|g| g.count).sum::<u64>(), n as u64);
    let sum = s.summary(GroupBy::Reason, &Filter::default(), 1).unwrap();
    assert_eq!(sum.groups[0].count, (n - n.div_ceil(3)) as u64);
    assert_eq!(sum.other_count, n.div_ceil(3) as u64);
    let p = s.list(&Filter::default(), None, 1000).unwrap();
    assert_eq!(p.items.len(), 1000);
    let mut total = p.items.len();
    let mut cursor = p.next_cursor;
    while let Some(c) = cursor {
        let p = s.list(&Filter::default(), Some(&c), 1000).unwrap();
        total += p.items.len();
        cursor = p.next_cursor;
    }
    assert_eq!(total, n);
}

/// A row like [`row`] whose findings are many and long-named, so its list
/// item is large (review of #78, R1: findings and names are unbounded).
fn wide_row(n: u8, time_ms: i64) -> Queued {
    let mut id = [0u8; 16];
    id[..6].copy_from_slice(&time_ms.to_be_bytes()[2..]);
    id[15] = n;
    let t = tx("/big?q=1", &[("Host", "x")], b"", BodyState::None);
    let findings = (0..60)
        .map(|i| {
            finding(
                LocationKind::Query,
                &format!("{i:03}{}", "n".repeat(900)),
                0..1,
            )
        })
        .collect();
    let mut r = Redactor::new(&[], 8192).event(&t, &report(findings), false);
    r.event.id = TransactionId::from_bytes(id);
    r.event.time_ms = time_ms;
    Queued::new(&r, NORMALISER_VERSION)
}

#[test]
fn the_budget_stops_reading_rows() {
    let dir = TempDir::new("bigrows");
    let (mut w, s) = open(&dir, 1 << 30);
    let rows: Vec<Queued> = (0..40).map(|n| wide_row(n, 1_000 + i64::from(n))).collect();
    w.insert(&rows).unwrap();
    let one = s.list(&Filter::default(), None, 1).unwrap().items[0]
        .to_list_item_json()
        .len();
    assert!(one > 50_000, "a large item: {one} bytes");
    // A budget of three items and a bit, `limit=1000`: four items per page,
    // and one row read beyond them (to know a next page exists), not 1000.
    let budget = 3 * one + 1;
    let mut seen = 0;
    let mut cursor = None;
    loop {
        let (p, read) = s
            .list_counted(&Filter::default(), "", cursor.as_deref(), 1000, budget)
            .unwrap();
        assert!(
            read <= p.items.len() + 1,
            "read {read} rows for {}",
            p.items.len()
        );
        assert!(p.items.len() <= 4);
        seen += p.items.len();
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, 40);
}

#[test]
fn summary_keys_are_cut() {
    let dir = TempDir::new("longkeys");
    let (mut w, s) = open(&dir, 1 << 30);
    let long = |tail: &str| format!("/{}{tail}", "a".repeat(600));
    let rows: Vec<Queued> = (0..3u8)
        .map(|n| {
            let t = tx(
                &long(&n.to_string()),
                &[("Host", "x")],
                b"",
                BodyState::None,
            );
            let mut r = Redactor::new(&[], 8192).event(&t, &report(vec![]), false);
            r.event.id = TransactionId::from_bytes({
                let mut id = [0u8; 16];
                id[15] = n;
                id[5] = 1;
                id
            });
            r.event.time_ms = 2_000 + i64::from(n);
            Queued::new(&r, NORMALISER_VERSION)
        })
        .collect();
    w.insert(&rows).unwrap();
    let sum = s.summary(GroupBy::Path, &Filter::default(), 10).unwrap();
    assert_eq!(sum.total, 3);
    assert_eq!(sum.groups.len(), 1, "one group: the first 512 bytes");
    assert_eq!(sum.groups[0].key.len(), SUMMARY_KEY_BYTES);
    assert_eq!(sum.groups[0].count, 3);
}

#[test]
fn restoring_a_label_restores_its_etag() {
    let dir = TempDir::new("restore");
    let (mut w, s) = open(&dir, 1 << 30);
    w.insert(&[row(1, 1_000, "203.0.113.7", true)]).unwrap();
    let id = s.list(&Filter::default(), None, 1).unwrap().items[0].id;
    let before = s.get(id).unwrap().unwrap();
    let kept = [LabelException {
        name: "x".into(),
        etag: "\"e1\"".into(),
    }];
    s.set_label(id, Label::Legit, None, &kept).unwrap();
    assert_ne!(s.get(id).unwrap().unwrap().etag, before.etag);
    s.restore_label(id, Label::None, &before.etag, &[]).unwrap();
    let after = s.get(id).unwrap().unwrap();
    assert_eq!(after.etag, before.etag);
    assert_eq!(after.event.label, Label::None);
    assert!(after.label_exceptions.is_empty());
    assert!(matches!(
        s.restore_label(id, Label::None, "W/\"x\"", &[]),
        Err(LabelError::PreconditionFailed)
    ));
}

#[test]
fn header_names_in_base64_fold_to_lower_case() {
    use LocationKind::Header;
    use Mode::Detect;
    use Verdict::Block as B;
    let dir = TempDir::new("b64fold");
    let (mut w, s) = open(&dir, 1 << 30);
    let a = "203.0.113.1";
    w.insert(&[
        flagged_row(
            0,
            Some(a),
            vec![("ml", Detect, B, vec![(Header, b"X-\xffA", "sqli", 0.9)])],
            false,
        ),
        flagged_row(
            1,
            Some(a),
            vec![("ml", Detect, B, vec![(Header, b"x-\xffa", "sqli", 0.9)])],
            false,
        ),
        // Not a header: the case stays.
        flagged_row(
            2,
            Some(a),
            vec![(
                "ml",
                Detect,
                B,
                vec![(LocationKind::Query, b"Q\xff", "sqli", 0.9)],
            )],
            false,
        ),
    ])
    .unwrap();
    let sum = s.summary(GroupBy::Field, &Filter::default(), 10).unwrap();
    let got: Vec<(String, Vec<u8>, u64)> = sum
        .groups
        .into_iter()
        .map(|g| {
            let f = g.field.unwrap();
            (f.kind, f.name, g.count)
        })
        .collect();
    assert_eq!(
        got,
        [
            ("header".to_owned(), b"x-\xffa".to_vec(), 2),
            ("query".to_owned(), b"Q\xff".to_vec(), 1),
        ]
    );
    assert_eq!(lower_base64("not base64!"), "not base64!");
}

#[test]
fn summary_total_is_zero_without_matches() {
    let dir = TempDir::new("sumzero");
    let (mut w, s) = open(&dir, 1 << 30);
    w.insert(&[row(1, 1000, "203.0.113.7", true)]).unwrap();
    for by in [GroupBy::Reason, GroupBy::Field, GroupBy::PathField] {
        let f = Filter {
            site: Some("none".into()),
            ..Filter::default()
        };
        let sum = s.summary(by, &f, 10).unwrap();
        assert_eq!((sum.total, sum.groups.len(), sum.other_count), (0, 0, 0));
    }
}

/// Rows `0..n`, one second apart, with unique ids in their columns; only
/// every `every`-th is sampled.
fn rare_rows(n: usize, every: usize) -> Vec<Queued> {
    (0..n)
        .map(|i| {
            let mut q = flagged_row(
                (i % 256) as u8,
                Some("203.0.113.1"),
                vec![(
                    "ml",
                    Mode::Detect,
                    Verdict::Block,
                    vec![(LocationKind::Query, b"q", "sqli", 0.9)],
                )],
                i % every == 0,
            );
            q.time_ms = 10_000 + i as i64 * 1000;
            q.id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            q
        })
        .collect()
}

#[test]
fn a_list_page_ends_at_the_time_budget_with_a_cursor_at_the_last_row_read() {
    let dir = TempDir::new("listbudget");
    let (mut w, s) = open(&dir, 1 << 30);
    let n = 50;
    w.insert(&rare_rows(n, 7)).unwrap();
    // No time at all: every page reads exactly one row, matching or not,
    // and the cursor resumes after it, so the pages still find every
    // match once, in order, and end.
    let s = s.with_read_budget(std::time::Duration::ZERO);
    let f = Filter {
        flag: Some("sampled".into()),
        ..Filter::default()
    };
    let mut found = Vec::new();
    let mut pages = 0;
    let mut empty = 0;
    let mut cursor = None;
    loop {
        let (p, read) = s
            .list_counted(&f, "", cursor.as_deref(), 100, PAGE_BUDGET)
            .unwrap();
        assert!(read <= 1, "read {read} rows");
        pages += 1;
        empty += usize::from(p.items.is_empty());
        found.extend(ids(&p));
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    // The record's id ends in the row number (the column id differs).
    let want: Vec<u8> = (0..n as u8).rev().filter(|i| i % 7 == 0).collect();
    assert_eq!(found, want);
    // One page per row, and a last, empty one: the budget ended the page
    // of the oldest row before the store could see it was the last.
    assert_eq!(pages, n + 1);
    assert_eq!(
        empty,
        n + 1 - want.len(),
        "pages without a match carry a cursor"
    );
}

#[test]
fn a_summary_over_its_time_budget_is_an_error_and_list_still_reads() {
    let dir = TempDir::new("sumbudget");
    let (mut w, s) = open(&dir, 1 << 30);
    // Header findings, so that the summary calls `shrike_lower_base64` once
    // per row; the test slows that function down, so the statement is
    // certain to be running when the budget's interrupt arrives, however
    // fast the machine is. (A budget alone was not always exceeded on fast
    // CI runners, and an interrupt before the first step does nothing.)
    let rows: Vec<Queued> = (0..1000)
        .map(|i| {
            let mut q = flagged_row(
                (i % 256) as u8,
                Some("203.0.113.1"),
                vec![(
                    "ml",
                    Mode::Detect,
                    Verdict::Block,
                    vec![(LocationKind::Header, b"X-Token", "sqli", 0.9)],
                )],
                true,
            );
            q.time_ms = 10_000 + i * 1000;
            q.id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            q
        })
        .collect();
    w.insert(&rows).unwrap();
    s.summarizer()
        .create_scalar_function(
            "shrike_lower_base64",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |ctx| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                ctx.get::<Option<String>>(0)
            },
        )
        .unwrap();
    // A summary's budget is SUMMARY_SCALE times this, half a second: long
    // enough that the statement has surely started when the interrupt
    // arrives, and a tenth of the 5 s the rows take.
    let s = s.with_read_budget(std::time::Duration::from_millis(100));
    let f = Filter {
        flag: Some("sampled".into()),
        ..Filter::default()
    };
    assert!(matches!(
        s.summary(GroupBy::PathField, &f, 10),
        Err(StoreError::OverBudget)
    ));
    // The list connection is another one, and a page cut by the budget
    // carries a cursor.
    let p = s.list(&Filter::default(), None, 10).unwrap();
    assert!(!p.items.is_empty());
    assert!(p.next_cursor.is_some());
}
