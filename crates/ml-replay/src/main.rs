//! `ml-replay`: scores requests with the real ML engine and a model bundle.
//!
//! The training pipeline's `calibrate` and `evaluate` stages (W11, spec 10.2
//! and 11.3) replay requests through this binary, so thresholds and
//! evaluation numbers come from the engine that serves traffic: the
//! normaliser, the prefilter, the score cache, the windowing, the
//! `max_windows` budget, ONNX Runtime with the engine's session settings,
//! and the decision. Nothing is reimplemented here.
//!
//! ```text
//! ml-replay --bundle PATH [--detect T] [--block T] [--workers N] [--max-windows N] < requests.jsonl > scores.jsonl
//! ```
//!
//! Each input line is one request: `method`, `target`, `headers` (a list of
//! `name`/`value`), `body` (optional) and `body_state` (`none`, `complete`,
//! `truncated`); every byte string is under `<key>` when it is UTF-8, else
//! under `<key>_base64` (the convention of contracts C3 and C7). Each
//! output line, in input order, is `{"score": s, "partial": p, "reason": r,
//! "verdict": v, "windows": w}`: the engine's decision score and reason,
//! whether the request was over the window budget, the engine's verdict
//! (`block` or `pass`) and the number of windows it scored.
//!
//! The engine is built with explicit thresholds, `--detect` and `--block`
//! (both 1 by default). With the defaults a decision's score is the
//! request's highest field score as the engine computes it, never raised
//! to a threshold, except for a request over the window budget, which the
//! engine raises to the detect threshold (spec 9.1) and flags `partial`.
//! With real thresholds the verdict is the engine's: a request is blocked
//! only when a scored window reaches the block threshold, never because it
//! is partial. The headers phase runs first; a request with a body then
//! runs the body phase on the same transaction, as the daemon does; the
//! request's score is the higher of the two decisions', its verdict
//! `block` if either blocks.
//!
//! The score cache is off (`MlEngine::without_cache`), so each request is
//! scored as if it were the first: its windows and score do not depend on
//! the order or the concurrency of the replay. (In the daemon a cached
//! field also skips the window budget; the replay is the stricter case.)
//!
//! The bundle must pass every load check of contract C6, golden vectors
//! included; its manifest thresholds are not used.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_ml::MlEngine;
use serde_json::{Value, json};
use shrike_core::{
    Action, Artifact, ArtifactRef, ArtifactStore, BodyState, Bytes, Client, Counter, Decision,
    Engine, EngineCx, EngineDeps, Gauge, Header, Histogram, HttpVersion, MetricsError,
    MetricsRegistry, Outcome, Phase, Request, StateStore, StoreError, Transaction, TransactionId,
    Verdict,
};

tokio::task_local! {
    /// The windows the engine scored for the request this task replays: the
    /// engine reports them once per request, in `observe`, to the histogram
    /// `shrike_ml_windows_per_request` (C8), from this task.
    static WINDOWS: std::cell::Cell<u64>;
}

/// The digest the engine config names; the store below serves the bundle
/// for it without hashing (the bundle is a local file of the pipeline).
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct Store(Arc<[u8]>);

impl ArtifactStore for Store {
    fn size(&self, _: &ArtifactRef) -> Result<Option<u64>, StoreError> {
        Ok(Some(self.0.len() as u64))
    }

    fn open(&self, r: &ArtifactRef) -> Result<Artifact, StoreError> {
        match r {
            ArtifactRef::Sha256(d) => Ok(Artifact {
                digest: *d,
                contents: Arc::clone(&self.0),
            }),
            ArtifactRef::Builtin(_) => Err(StoreError::new("only the bundle given is served")),
        }
    }
}

struct NoState;

impl StateStore for NoState {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }
    fn put(&self, _: &[u8], _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }
    fn delete(&self, _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Metrics are not reported, except the windows of each request (`WINDOWS`).
struct Discard;

struct WindowsPerRequest;

impl Histogram for WindowsPerRequest {
    fn observe(&self, v: f64) {
        let _ = WINDOWS.try_with(|w| w.set(v as u64));
    }
}

impl Counter for Discard {
    fn inc_by(&self, _: u64) {}
}
impl Gauge for Discard {
    fn set(&self, _: f64) {}
}
impl Histogram for Discard {
    fn observe(&self, _: f64) {}
}

impl MetricsRegistry for Discard {
    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError> {
        Ok(Arc::new(Discard))
    }
    fn gauge(&self, _: &str, _: &str, _: &[(&str, &str)]) -> Result<Arc<dyn Gauge>, MetricsError> {
        Ok(Arc::new(Discard))
    }
    fn histogram(
        &self,
        name: &str,
        _: &str,
        _: &[(&str, &str)],
        _: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError> {
        if name == "shrike_ml_windows_per_request" {
            Ok(Arc::new(WindowsPerRequest))
        } else {
            Ok(Arc::new(Discard))
        }
    }
}

/// A byte string stored as `<key>` (UTF-8) or `<key>_base64`.
fn bytes_of(obj: &Value, key: &str) -> Result<Option<Bytes>, String> {
    if let Some(v) = obj.get(key) {
        return match v.as_str() {
            Some(s) => Ok(Some(Bytes::from(s.to_owned()))),
            None => Err(format!("{key} must be a string")),
        };
    }
    match obj.get(format!("{key}_base64")) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(shrike_core::base64::decode)
            .map(|b| Some(Bytes::from(b)))
            .ok_or_else(|| format!("{key}_base64 must be base64")),
    }
}

fn required(obj: &Value, key: &str) -> Result<Bytes, String> {
    bytes_of(obj, key)?.ok_or_else(|| format!("{key} is missing"))
}

/// One input line as a transaction and its body.
fn parse(line: &str, n: u64) -> Result<(Transaction, Option<(Bytes, BodyState)>), String> {
    let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let mut r = Request::new(
        required(&v, "method")?,
        required(&v, "target")?,
        HttpVersion::Http11,
    );
    for h in v
        .get("headers")
        .and_then(Value::as_array)
        .ok_or("headers must be an array")?
    {
        r.headers.push(Header {
            name: required(h, "name")?,
            value: required(h, "value")?,
        });
    }
    let state = match v
        .get("body_state")
        .and_then(Value::as_str)
        .unwrap_or("none")
    {
        "none" => BodyState::None,
        "complete" => BodyState::Complete,
        "truncated" => BodyState::Truncated,
        other => return Err(format!("unknown body_state {other:?}")),
    };
    let body = match state {
        BodyState::None => None,
        s => Some((bytes_of(&v, "body")?.unwrap_or_default(), s)),
    };
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    let tx = Transaction::new(
        TransactionId::from_bytes(id),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        r,
    );
    Ok((tx, body))
}

async fn score(
    engine: &Arc<dyn Engine>,
    tx: Transaction,
    body: Option<(Bytes, BodyState)>,
) -> Result<Value, String> {
    WINDOWS
        .scope(std::cell::Cell::new(0), score_in_scope(engine, tx, body))
        .await
}

async fn score_in_scope(
    engine: &Arc<dyn Engine>,
    mut tx: Transaction,
    body: Option<(Bytes, BodyState)>,
) -> Result<Value, String> {
    let mut cx = EngineCx::new(Instant::now() + Duration::from_secs(600), &[]);
    let mut decisions: Vec<Decision> = vec![
        engine
            .inspect(Phase::RequestHeaders, &tx, &mut cx)
            .await
            .map_err(|e| e.to_string())?,
    ];
    if let Some((b, state)) = body {
        tx.set_body(b, state);
        decisions.push(
            engine
                .inspect(Phase::RequestBody, &tx, &mut cx)
                .await
                .map_err(|e| e.to_string())?,
        );
    }
    let best = decisions
        .iter()
        .max_by(|a, b| a.score.get().total_cmp(&b.score.get()))
        .ok_or("no decision")?;
    let partial = decisions
        .iter()
        .any(|d| d.has_tag(Decision::PARTIAL_INSPECTION));
    let block = decisions.iter().any(|d| d.verdict == Verdict::Block);
    let (score, reason) = (best.score.get(), best.reason.as_str().to_owned());
    let outcome = Outcome::new(
        if block { Action::Block } else { Action::Allow },
        None,
        None,
        None,
    );
    engine.observe(&tx, &outcome, &mut cx).await;
    let windows = WINDOWS.with(std::cell::Cell::get);
    Ok(json!({
        "score": score,
        "partial": partial,
        "reason": reason,
        "verdict": if block { "block" } else { "pass" },
        "windows": windows,
    }))
}

fn usage() -> ! {
    eprintln!(
        "usage: ml-replay --bundle PATH [--detect T] [--block T] [--workers N] [--max-windows N] < requests.jsonl > scores.jsonl"
    );
    std::process::exit(2);
}

fn main() {
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        match (k.as_str(), it.next()) {
            ("--bundle" | "--workers" | "--max-windows" | "--detect" | "--block", Some(v)) => {
                args.insert(k, v);
            }
            _ => usage(),
        }
    }
    let Some(path) = args.get("--bundle") else {
        usage()
    };
    let workers: usize = args
        .get("--workers")
        .map_or(Ok(4), |w| w.parse())
        .unwrap_or_else(|_| usage());
    let max_windows: u64 = args
        .get("--max-windows")
        .map_or(Ok(32), |w| w.parse())
        .unwrap_or_else(|_| usage());
    let threshold = |key: &str| -> f64 {
        args.get(key)
            .map_or(Ok(1.0), |t| t.parse::<f64>())
            .ok()
            .filter(|t| (0.0..=1.0).contains(t))
            .unwrap_or_else(|| usage())
    };
    let (detect, block) = (threshold("--detect"), threshold("--block"));
    let bundle = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ml-replay: reading {path}: {e}");
            std::process::exit(1);
        }
    };
    let deps = EngineDeps {
        state: Arc::new(NoState),
        artifacts: Arc::new(Store(Arc::from(bundle))),
        metrics: Arc::new(Discard),
        span: tracing::Span::none(),
    };
    let spec = json!({
        "model": format!("sha256:{DIGEST}"),
        "thresholds": {"detect": detect, "block": block},
        "max_windows": max_windows,
        "runtime": {"workers": workers},
    });
    let engine: Arc<dyn Engine> = match MlEngine::build(&spec, &deps) {
        Ok(e) => Arc::new(e.without_cache()),
        Err(e) => {
            eprintln!("ml-replay: the engine refused the bundle: {e}");
            std::process::exit(1);
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers.max(1))
        .build()
        .unwrap_or_else(|e| {
            eprintln!("ml-replay: starting the runtime: {e}");
            std::process::exit(1);
        });
    let mut inputs = Vec::new();
    for (n, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line.unwrap_or_else(|e| {
            eprintln!("ml-replay: reading input: {e}");
            std::process::exit(1);
        });
        match parse(&line, n as u64) {
            Ok(x) => inputs.push(x),
            Err(e) => {
                eprintln!("ml-replay: line {}: {e}", n + 1);
                std::process::exit(1);
            }
        }
    }
    let total = inputs.len();
    // At most a few requests per worker in flight, below the pool's queue
    // of 16 batches per worker, so the engine never reports `overloaded`.
    let in_flight = workers.max(1) * 4;
    let results: Vec<Result<Value, String>> = runtime.block_on(async move {
        let mut out: Vec<Option<Result<Value, String>>> = (0..total).map(|_| None).collect();
        let mut set = tokio::task::JoinSet::new();
        for (i, (tx, body)) in inputs.into_iter().enumerate() {
            if set.len() >= in_flight {
                match set.join_next().await {
                    Some(Ok((j, r))) => out[j] = Some(r),
                    Some(Err(e)) => {
                        eprintln!("ml-replay: a task failed: {e}");
                        std::process::exit(1);
                    }
                    None => {}
                }
            }
            let e = Arc::clone(&engine);
            set.spawn(async move { (i, score(&e, tx, body).await) });
        }
        while let Some(done) = set.join_next().await {
            match done {
                Ok((j, r)) => out[j] = Some(r),
                Err(e) => {
                    eprintln!("ml-replay: a task failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        out.into_iter()
            .map(|r| r.unwrap_or_else(|| Err("not scored".to_owned())))
            .collect()
    });
    let mut w = std::io::BufWriter::new(std::io::stdout().lock());
    for (n, r) in results.into_iter().enumerate() {
        match r {
            Ok(v) => {
                if writeln!(w, "{v}").is_err() {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("ml-replay: request {}: {e}", n + 1);
                std::process::exit(1);
            }
        }
    }
    if w.flush().is_err() {
        std::process::exit(1);
    }
}
