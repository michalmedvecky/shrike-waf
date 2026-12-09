//! Redaction benchmark: the cost of building a redacted event (contract
//! C7) on the request path, from a typical request up to the largest body
//! and prefix the configuration allows (`events.capture_body_bytes` 1 MiB
//! of a 16 MiB body).
//!
//! Run with `cargo bench -p shrike-events --bench redaction`. Optional
//! arguments filter the cases by name. The same small standard-library
//! harness as the normaliser benchmark: warm up, then time batches and
//! report the median and the 99th percentile per call. The request's
//! normalised view is built before timing, as on the request path the
//! engines have built it already; what is timed is redaction, evidence and
//! the event itself.

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shrike_core::pipeline::{EngineRecord, Report};
use shrike_core::{
    Action, BodyState, Bytes, Client, Decision, FieldRef, Finding, Header, HttpVersion,
    LocationKind, Mode, Outcome, Phase, Reason, Request, Score, Transaction, TransactionId,
    Verdict,
};
use shrike_events::Redactor;

fn tx(target: &str, ct: &str, body: Vec<u8>) -> Transaction {
    let mut r = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    let headers = [
        ("Host", "shop.example.com"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ),
        (
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        (
            "Referer",
            "https://shop.example.com/reset?token=abcdef&page=2",
        ),
        (
            "Cookie",
            "session=6f1c2a9e0b7d4c3fa8e5; theme=dark; consent=1",
        ),
        ("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x"),
        ("Content-Type", ct),
    ];
    r.headers = headers
        .iter()
        .map(|(n, v)| Header {
            name: Bytes::copy_from_slice(n.as_bytes()),
            value: Bytes::copy_from_slice(v.as_bytes()),
        })
        .collect();
    r.has_body = !body.is_empty();
    let mut t = Transaction::new(
        TransactionId::from_bytes([7; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: Some("203.0.113.7:5000".parse().unwrap()),
        },
        r,
    );
    if !body.is_empty() {
        t.set_body(Bytes::from(body), BodyState::Complete);
    }
    t.parsed();
    t
}

fn report(kind: LocationKind, name: &str) -> Report {
    let mut d = Decision::new(
        Verdict::Block,
        Score::new(0.9).unwrap(),
        Reason::from_static("ml.sqli"),
        "SQL injection",
    );
    d.findings.push(
        Finding::new(
            FieldRef::new(kind, name.as_bytes().to_vec()).unwrap(),
            "sqli",
            Score::new(0.9).unwrap(),
            0..8,
        )
        .unwrap(),
    );
    Report {
        site: Arc::from("default"),
        revision: 1,
        outcome: Outcome::new(Action::Block, None, None, None),
        records: vec![EngineRecord {
            config: Arc::from("ml-default"),
            engine: "ml",
            mode: Mode::Block,
            phase: Phase::RequestBody,
            duration: Duration::from_micros(500),
            decision: Some(d),
            failure: None,
        }],
        would_block: false,
        duration: Duration::from_micros(800),
        foreign_reasons: 0,
    }
}

struct Case {
    name: &'static str,
    tx: Transaction,
    report: Report,
    capture: usize,
}

const BIG: usize = 16 << 20;

fn cases() -> Vec<Case> {
    let form = "application/x-www-form-urlencoded";
    let login =
        b"username=alice%40example.com&password=correct+horse+battery&remember=on&csrf=a1b2c3"
            .to_vec();
    let mut json = String::from("{\"items\":[");
    for i in 0..40 {
        json.push_str(&format!(
            "{{\"sku\":\"SKU-{i:05}\",\"qty\":{i},\"token\":\"t{i}\"}},"
        ));
    }
    json.push_str("{}],\"password\":\"x\"}");
    // A 16 MiB form body in 200 pairs (within the normaliser's field
    // limit, so the body is split and its prefix stored), every tenth one
    // sensitive, values percent-encoded.
    let value = "%27+OR+1%3D1--+".repeat(BIG / 200 / 15);
    let mut big = Vec::with_capacity(BIG);
    for i in 0..200 {
        let name = if i % 10 == 0 { "password" } else { "comment" };
        big.extend_from_slice(format!("{name}{i}={value}&").as_bytes());
    }
    let mut big_json = Vec::with_capacity(BIG);
    big_json.push(b'[');
    let text = "v".repeat(BIG / 100 / 2);
    for i in 0..100 {
        big_json.extend_from_slice(
            format!("{{\"a\":\"{text}\",\"api_key\":\"{text}{i}\"}},").as_bytes(),
        );
    }
    big_json.extend_from_slice(b"{}]");
    let long = "x".repeat(BIG);
    vec![
        Case {
            name: "form_login",
            tx: tx("/login?next=%2F", form, login),
            report: report(LocationKind::Form, "password"),
            capture: 8192,
        },
        Case {
            name: "json_4k",
            tx: tx("/api/orders", "application/json", json.into_bytes()),
            report: report(LocationKind::Json, "/items/0/sku"),
            capture: 8192,
        },
        Case {
            name: "form_16m_capture_1m",
            tx: tx("/upload", form, big),
            report: report(LocationKind::Form, "password0"),
            capture: 1 << 20,
        },
        Case {
            name: "text_16m_capture_1m",
            tx: tx("/upload", "text/plain", vec![b'x'; BIG]),
            report: report(LocationKind::BodyRaw, ""),
            capture: 1 << 20,
        },
        Case {
            name: "json_16m_capture_1m",
            tx: tx("/upload", "application/json", big_json),
            report: report(LocationKind::Json, "/0/a"),
            capture: 1 << 20,
        },
        // One 16 MiB name (a hostile client): matching is capped, the body
        // is withheld, the cost stays constant.
        Case {
            name: "long_name_form_16m",
            tx: tx("/upload?q=1", form, long.clone().into_bytes()),
            report: report(LocationKind::Query, "q"),
            capture: 1 << 20,
        },
        Case {
            name: "long_name_json_16m",
            tx: tx(
                "/upload?q=1",
                "application/json",
                format!("{{\"{long}\":1}}").into_bytes(),
            ),
            report: report(LocationKind::Query, "q"),
            capture: 1 << 20,
        },
        Case {
            name: "long_name_multipart_16m",
            tx: tx(
                "/upload?q=1",
                "multipart/form-data; boundary=B",
                format!(
                    "--B\r\nContent-Disposition: form-data; name=\"{long}\"\r\n\r\nv\r\n--B--\r\n"
                )
                .into_bytes(),
            ),
            report: report(LocationKind::Query, "q"),
            capture: 1 << 20,
        },
    ]
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn main() {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    println!(
        "{:<26} {:>12} {:>12} {:>9} {:>7}",
        "case", "median", "p99", "prefix", "fields"
    );
    for case in cases() {
        if !filters.is_empty() && !filters.iter().any(|f| case.name.contains(f.as_str())) {
            continue;
        }
        let r = Redactor::new(&[], case.capture);
        let run = || black_box(r.event(black_box(&case.tx), black_box(&case.report), false));
        let prefix = run().event.body.prefix.len();
        let fields = case.tx.parsed().fields().len();
        let start = Instant::now();
        let mut calls = 0u32;
        while start.elapsed() < Duration::from_millis(300) || calls < 3 {
            run();
            calls += 1;
        }
        let per_call = start.elapsed() / calls;
        let batch = u32::try_from(Duration::from_millis(2).as_nanos() / per_call.as_nanos().max(1))
            .unwrap_or(u32::MAX)
            .max(1);
        let rounds = if per_call > Duration::from_millis(5) {
            40
        } else {
            200
        };
        let mut samples = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let t = Instant::now();
            for _ in 0..batch {
                run();
            }
            samples.push(t.elapsed() / batch);
        }
        samples.sort();
        println!(
            "{:<26} {:>12?} {:>12?} {:>9} {:>7}",
            case.name,
            percentile(&samples, 0.5),
            percentile(&samples, 0.99),
            prefix,
            fields
        );
    }
}
