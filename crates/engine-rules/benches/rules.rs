//! Benchmark of the rules engine on the hot path: `inspect` over an already
//! normalised view, so only the rules are measured (the normaliser has its
//! own benchmark in shrike-core).
//!
//! Run with `cargo bench -p engine-rules --bench rules`. Prints the median
//! and the 99th percentile of the time per call over batches of calls. No
//! external benchmark crate, as in engine-noop's benchmark.

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_rules::RulesEngine;
use shrike_core::{
    BodyState, Bytes, Client, Engine, EngineCx, Header, HttpVersion, Phase, Request, Transaction,
    TransactionId,
};

const BATCH: u32 = 1_000;
const BATCHES: usize = 200;

fn tx(target: &str, content_type: Option<&str>, body: Option<String>) -> Transaction {
    let mut request = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    let mut headers = vec![
        ("Host", "shop.test".to_owned()),
        ("User-Agent", "Mozilla/5.0".to_owned()),
        ("Accept", "text/html".to_owned()),
    ];
    if let Some(ct) = content_type {
        headers.push(("Content-Type", ct.to_owned()));
    }
    for (name, value) in headers {
        request.headers.push(Header {
            name: Bytes::copy_from_slice(name.as_bytes()),
            value: Bytes::from(value),
        });
    }
    let mut tx = Transaction::new(
        TransactionId::from_bytes([9; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        request,
    );
    if let Some(body) = body {
        tx.set_body(Bytes::from(body), BodyState::Complete);
    }
    // Build the view outside the measured loop.
    black_box(tx.parsed());
    tx
}

fn bench(rt: &tokio::runtime::Runtime, name: &str, tx: &Transaction) {
    let engine = RulesEngine;
    let deadline = Instant::now() + Duration::from_secs(3600);
    let mut per_call: Vec<Duration> = Vec::with_capacity(BATCHES);
    rt.block_on(async {
        let call = || async {
            let mut cx = EngineCx::new(deadline, &[]);
            black_box(engine.inspect(Phase::RequestBody, tx, &mut cx).await)
        };
        for _ in 0..BATCH {
            call().await.unwrap();
        }
        for _ in 0..BATCHES {
            let start = Instant::now();
            for _ in 0..BATCH {
                call().await.unwrap();
            }
            per_call.push(start.elapsed() / BATCH);
        }
    });
    per_call.sort_unstable();
    let fields = tx.parsed().fields().len();
    println!(
        "{name:<40} {fields:>5} fields   median {:>7.0} ns   p99 {:>7.0} ns",
        per_call[BATCHES / 2].as_nanos(),
        per_call[BATCHES * 99 / 100].as_nanos()
    );
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    println!(
        "rules engine inspect per call ({BATCHES} batches of {BATCH}, {} {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    bench(&rt, "GET, 1 query parameter", &tx("/p?id=42", None, None));
    let form: String = (0..50)
        .map(|i| format!("field{i}=value{i}"))
        .collect::<Vec<_>>()
        .join("&");
    bench(
        &rt,
        "form, 50 parameters, no match",
        &tx(
            "/f",
            Some("application/x-www-form-urlencoded"),
            Some(form.clone()),
        ),
    );
    bench(
        &rt,
        "form, 50 parameters, 2 matches",
        &tx(
            "/f?LD_DEBUG=all",
            Some("application/x-www-form-urlencoded"),
            Some(format!("{form}&filename=x.php")),
        ),
    );
    let json = format!(
        "{{{}}}",
        (0..200)
            .map(|i| format!("\"k{i}\":{{\"name\":\"file{i}.txt\"}}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    bench(
        &rt,
        "JSON, 200 objects with a name key",
        &tx("/api", Some("application/json"), Some(json)),
    );
    let many: String = (0..1000)
        .map(|i| format!("LD_X{i}=1"))
        .collect::<Vec<_>>()
        .join("&");
    bench(
        &rt,
        "form, 1000 loader names (capped)",
        &tx("/f", Some("application/x-www-form-urlencoded"), Some(many)),
    );
}
