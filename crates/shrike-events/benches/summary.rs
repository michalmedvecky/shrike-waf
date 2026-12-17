//! Event read benchmark: every summary dimension, with and without the
//! `flag` and `config` filters, and list pages with a filter that rarely
//! matches, over a generated store (C3 "Time budget", README "Benchmark").
//!
//! Run with `cargo bench -p shrike-events --bench summary`. The store has
//! `SHRIKE_BENCH_EVENTS` events (default 200 000) spread over 24 hours:
//! 300 paths, 5000 clients, two EngineConfigs (`ml-a` in block mode,
//! `ml-b` in detect mode), one to three findings each, header names in
//! mixed case. A third of the events are would-block for `ml-b`; one in
//! 2000 is `sampled`, the rare flag of the list case. Each case runs three
//! times without a time budget and reports the median, so the figures are
//! the raw cost; the last column says whether the default budget
//! (`SUMMARY_BUDGET`) would have cut it. The store is built once in a
//! temporary directory and deleted at the end.

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shrike_core::pipeline::{EngineRecord, Report};
use shrike_core::{
    Action, Bytes, Client, Decision, FieldRef, Finding, Header, HttpVersion, LocationKind, Mode,
    NORMALISER_VERSION, Outcome, Phase, Reason, Request, Score, Transaction, TransactionId,
    Verdict,
};
use shrike_events::store::{Queued, Writer};
use shrike_events::{EventStore, Filter, GroupBy, PAGE_BUDGET, Redactor, SUMMARY_BUDGET, db_path};

const DAY_MS: i64 = 86_400_000;

/// A small deterministic generator (xorshift), so every run builds the
/// same store.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn tx(target: &str, client: [u8; 4]) -> Transaction {
    let mut r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    r.headers = [
        ("Host", "shop.example.com"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Firefox/140.0",
        ),
        ("Accept", "text/html"),
    ]
    .iter()
    .map(|(n, v)| Header {
        name: Bytes::copy_from_slice(n.as_bytes()),
        value: Bytes::copy_from_slice(v.as_bytes()),
    })
    .collect();
    let t = Transaction::new(
        TransactionId::from_bytes([7; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: Some(std::net::SocketAddr::from((client, 40_000))),
        },
        r,
    );
    t.parsed();
    t
}

const FIELDS: [(LocationKind, &str); 6] = [
    (LocationKind::Query, "q"),
    (LocationKind::Query, "id"),
    (LocationKind::Form, "comment"),
    (LocationKind::Header, "X-Api-Key"),
    (LocationKind::Header, "x-api-key"),
    (LocationKind::Cookie, "session"),
];

fn decision(rng: &mut Rng, verdict: Verdict) -> Decision {
    let score = 0.5 + rng.below(50) as f64 / 100.0;
    let mut d = Decision::new(
        verdict,
        Score::new(score).unwrap(),
        Reason::from_static("ml.sqli"),
        "SQL injection",
    );
    for _ in 0..=rng.below(3) {
        let (kind, name) = FIELDS[rng.below(FIELDS.len() as u64) as usize];
        let s = 0.3 + rng.below(70) as f64 / 100.0;
        d.findings.push(
            Finding::new(
                FieldRef::new(kind, name.as_bytes().to_vec()).unwrap(),
                "sqli",
                Score::new(s).unwrap(),
                0..4,
            )
            .unwrap(),
        );
    }
    d
}

fn record(config: &str, mode: Mode, d: Decision) -> EngineRecord {
    EngineRecord {
        config: Arc::from(config),
        engine: "ml",
        mode,
        phase: Phase::RequestHeaders,
        duration: Duration::from_micros(400),
        decision: Some(d),
        failure: None,
    }
}

fn event(rng: &mut Rng, i: usize, now: i64, redactor: &Redactor) -> Queued {
    let path = rng.below(300);
    let client = rng.below(5000) as u32;
    let c = client.to_be_bytes();
    let t = tx(
        &format!("/shop/item{path}?q=1&id={i}"),
        [203, 0, c[2], c[3]],
    );
    let would_block = rng.below(3) == 0;
    let a = decision(rng, Verdict::Pass);
    let b = decision(
        rng,
        if would_block {
            Verdict::Block
        } else {
            Verdict::Pass
        },
    );
    let report = Report {
        site: Arc::from(["default", "shop", "api"][rng.below(3) as usize]),
        revision: 1,
        outcome: Outcome::new(Action::Allow, None, None, None),
        records: vec![
            record("ml-a", Mode::Block, a),
            record("ml-b", Mode::Detect, b),
        ],
        would_block,
        duration: Duration::from_micros(800),
        foreign_reasons: 0,
    };
    let mut r = redactor.event(&t, &report, i.is_multiple_of(2000));
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&(i as u64).to_be_bytes());
    r.event.id = TransactionId::from_bytes(id);
    r.event.time_ms = now - DAY_MS + (i as i64 * DAY_MS) / 1_000_000;
    Queued::new(&r, NORMALISER_VERSION)
}

fn median(mut f: impl FnMut() -> Duration) -> Duration {
    let mut t: Vec<Duration> = (0..3).map(|_| f()).collect();
    t.sort();
    t[1]
}

fn row(name: &str, d: Duration, note: &str) {
    let cut = if d > SUMMARY_BUDGET { "cut" } else { "" };
    println!("{name:<44} {:>9.3} s {cut:>4}  {note}", d.as_secs_f64());
}

fn main() {
    let n: usize = std::env::var("SHRIKE_BENCH_EVENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let dir = std::env::temp_dir().join(format!("shrike-bench-summary-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = db_path(&dir);
    let now = shrike_events::time::now_ms();
    {
        let mut w = Writer::open(&path, 64 << 30, 7).unwrap();
        let mut rng = Rng(0x5eed_1234_abcd_ef01);
        let redactor = Redactor::new(&[], 8192);
        let built = Instant::now();
        let mut batch = Vec::with_capacity(5000);
        for i in 0..n {
            batch.push(event(&mut rng, i, now, &redactor));
            if batch.len() == 5000 {
                w.insert(&batch).unwrap();
                batch.clear();
            }
        }
        w.insert(&batch).unwrap();
        eprintln!("built {n} events in {:.1} s", built.elapsed().as_secs_f64());
    }
    let (count, bytes): (i64, i64) = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*), sum(length(record)) FROM events",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let file = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    println!(
        "{count} events, {:.0} bytes of record each ({:.0} MB of records, {:.0} MB file)",
        bytes as f64 / count as f64,
        bytes as f64 / 1e6,
        file as f64 / 1e6
    );
    let store = EventStore::open(&path)
        .unwrap()
        .with_read_budget(Duration::from_secs(3600));
    let f = |flag: bool, config: bool| Filter {
        flag: flag.then(|| "would_block".to_owned()),
        config: config.then(|| "ml-b".to_owned()),
        ..Filter::default()
    };
    for (name, by) in [
        ("reason", GroupBy::Reason),
        ("path", GroupBy::Path),
        ("client", GroupBy::Client),
        ("site", GroupBy::Site),
        ("field", GroupBy::Field),
        ("path,field", GroupBy::PathField),
    ] {
        for (label, flag, config) in [
            ("", false, false),
            (" flag", true, false),
            (" config", false, true),
            (" flag+config", true, true),
        ] {
            let filter = f(flag, config);
            let mut total = 0;
            let d = median(|| {
                let t = Instant::now();
                total = black_box(store.summary(by, &filter, 100).unwrap()).total;
                t.elapsed()
            });
            row(
                &format!("summary {name}{label}"),
                d,
                &format!("{total} events"),
            );
        }
    }
    // A rare flag: the first page with no budget (the whole store), then
    // the pages a client follows with the default budget.
    let rare = Filter {
        flag: Some("sampled".to_owned()),
        ..Filter::default()
    };
    let mut found = 0;
    let d = median(|| {
        let t = Instant::now();
        found = black_box(store.list(&rare, None, 100).unwrap()).items.len();
        t.elapsed()
    });
    row("list flag=sampled, limit 100", d, &format!("{found} items"));
    let common = f(true, true);
    let d = median(|| {
        let t = Instant::now();
        black_box(store.list(&common, None, 100).unwrap());
        t.elapsed()
    });
    row("list flag+config, limit 100", d, "");
    drop(store);
    let store = EventStore::open(&path).unwrap();
    let (mut pages, mut items, mut longest) = (0, 0, Duration::ZERO);
    let mut cursor: Option<String> = None;
    let all = Instant::now();
    loop {
        let t = Instant::now();
        let p = store
            .list_page(&rare, "", cursor.as_deref(), 100, PAGE_BUDGET)
            .unwrap();
        longest = longest.max(t.elapsed());
        pages += 1;
        items += p.items.len();
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    println!(
        "list flag=sampled, default budget: {items} items in {pages} pages, {:.3} s, longest page {:.3} s",
        all.elapsed().as_secs_f64(),
        longest.as_secs_f64()
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
