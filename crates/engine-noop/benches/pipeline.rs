//! Benchmark of the pipeline's own overhead on the hot path (spec 11.4):
//! `Site::start`, phase `request_headers` and `Run::finish` with `noop`
//! engines that answer at once, so only the pipeline is measured.
//!
//! Run with `cargo bench -p engine-noop --bench pipeline`. Prints the
//! median and the 99th percentile of the time per transaction over batches
//! of transactions. No external benchmark crate: a plain loop keeps the
//! dependency list short (AGENTS.md principle 1).

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_noop::NoopEngine;
use serde_json::{Value, json};
use shrike_core::pipeline::{
    EngineEntry, Exception, ExceptionAction, ExceptionMatch, PathMatch, PathMatchKind, Policy, Site,
};
use shrike_core::{Bytes, Client, Header, HttpVersion, Mode, Request, Transaction, TransactionId};

const BATCH: u32 = 1_000;
const BATCHES: usize = 200;

fn noop(config: &str, mode: Mode, spec: Value) -> EngineEntry {
    let engine = Arc::new(NoopEngine::from_spec(&spec).unwrap());
    EngineEntry::new(config, "noop", mode, engine)
}

fn tx() -> Transaction {
    let mut request = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::from_static(b"/products/42?ref=home"),
        HttpVersion::Http11,
    );
    for (name, value) in [
        (&b"Host"[..], &b"shop.example"[..]),
        (b"User-Agent", b"Mozilla/5.0"),
        (b"Accept", b"text/html"),
    ] {
        request.headers.push(Header {
            name: Bytes::from_static(name),
            value: Bytes::from_static(value),
        });
    }
    Transaction::new(
        TransactionId::from_bytes([9; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        request,
    )
}

fn bench(rt: &tokio::runtime::Runtime, name: &str, site: Site) {
    let site = Arc::new(site);
    let tx = tx();
    let mut per_tx: Vec<Duration> = Vec::with_capacity(BATCHES);
    rt.block_on(async {
        // Warm up.
        for _ in 0..BATCH {
            let mut run = site.start(&tx, Instant::now());
            black_box(run.request_headers(&tx).await);
            black_box(run.finish());
        }
        for _ in 0..BATCHES {
            let start = Instant::now();
            for _ in 0..BATCH {
                let mut run = site.start(&tx, Instant::now());
                black_box(run.request_headers(&tx).await);
                black_box(run.finish());
            }
            per_tx.push(start.elapsed() / BATCH);
        }
    });
    per_tx.sort_unstable();
    let median = per_tx[BATCHES / 2];
    let p99 = per_tx[BATCHES * 99 / 100];
    println!(
        "{name:<44} median {:>7.0} ns   p99 {:>7.0} ns",
        median.as_nanos(),
        p99.as_nanos()
    );
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    println!(
        "pipeline overhead per transaction ({BATCHES} batches of {BATCH}, {} {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    bench(
        &rt,
        "empty policy",
        Site::new("default", Arc::new(Policy::new(vec![]))),
    );
    bench(
        &rt,
        "1 engine, detect, pass",
        Site::new(
            "default",
            Arc::new(Policy::new(vec![noop("a", Mode::Detect, json!({}))])),
        ),
    );
    bench(
        &rt,
        "1 engine, block, block",
        Site::new(
            "default",
            Arc::new(Policy::new(vec![noop(
                "a",
                Mode::Block,
                json!({"verdict": "block"}),
            )])),
        ),
    );
    let three = || {
        Arc::new(Policy::new(vec![
            noop("a", Mode::Detect, json!({})),
            noop("b", Mode::Block, json!({})),
            noop(
                "c",
                Mode::Block,
                json!({"phases": ["request_headers", "log"]}),
            ),
        ]))
    };
    bench(&rt, "3 engines, pass", Site::new("default", three()));
    let exceptions = vec![
        Exception::new(
            "health",
            vec![Arc::from("a")],
            ExceptionMatch {
                path: Some(PathMatch::new(PathMatchKind::Prefix, &b"/health/"[..]).unwrap()),
                ..Default::default()
            },
            ExceptionAction::SkipEngine,
        )
        .unwrap(),
        Exception::new(
            "options",
            vec![Arc::from("b")],
            ExceptionMatch {
                method: Some(Bytes::from_static(b"OPTIONS")),
                ..Default::default()
            },
            ExceptionAction::SkipEngine,
        )
        .unwrap(),
    ];
    bench(
        &rt,
        "3 engines, pass, 2 exceptions (no match)",
        Site::new("default", three()).with_exceptions(exceptions),
    );
}
