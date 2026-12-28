//! The `ml` engine end to end with the fixture bundle
//! (`testdata/model-bundle/valid/tiny.swm`): build, the scoring path of
//! spec 9.1, thresholds and sensitivities, the window budget, the cache,
//! overload and the metrics.
//!
//! The fixture model gives each attack class one marker byte (`<` is xss,
//! `'` sqli, ...): a window with one scores about 0.97 to 0.99, plain text
//! 0.05 to 0.15. Its manifest thresholds are low 0.8/0.95, medium 0.5/0.9,
//! high 0.3/0.7 (detect/block).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine_ml::{MlEngine, MlFactory};
use serde_json::{Value, json};
use shrike_core::{
    Action, Artifact, ArtifactRef, ArtifactStore, BodyState, Bytes, Client, ConfigError, Counter,
    Decision, Engine, EngineCx, EngineDeps, EngineErrorKind, EngineFactory, FieldRef, Finding,
    Gauge, Header, Health, Histogram, HttpVersion, LocationKind, MetricsError, MetricsRegistry,
    Outcome, Phase, Request, Sha256Digest, StateStore, StoreError, Transaction, TransactionId,
    Verdict,
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// `valid/prefilter-2.swm`: the fixture model with prefilter version 2.
const PREFILTER_2_DIGEST: &str = "3333333333333333333333333333333333333333333333333333333333333333";
/// `valid/format-2.swm`: the fixture model with the field-aware input.
const FORMAT_2_DIGEST: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn fixture(rel: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/model-bundle")
            .join(rel),
    )
    .unwrap()
}

struct Store(BTreeMap<String, Arc<[u8]>>);

/// An artifact the store reports as 65 MiB: its bytes are never read.
const HUGE: &str = "2222222222222222222222222222222222222222222222222222222222222222";

impl ArtifactStore for Store {
    fn size(&self, r: &ArtifactRef) -> Result<Option<u64>, StoreError> {
        match r {
            ArtifactRef::Sha256(d) if d.to_string() == HUGE => Ok(Some(65 << 20)),
            _ => Ok(None),
        }
    }

    fn open(&self, r: &ArtifactRef) -> Result<Artifact, StoreError> {
        if matches!(r, ArtifactRef::Sha256(d) if d.to_string() == HUGE) {
            panic!("a bundle over 64 MiB was read");
        }
        // The store verified `builtin:general` against its digest list:
        // the fixture bundle.
        let d: Sha256Digest = match r {
            ArtifactRef::Sha256(d) => *d,
            ArtifactRef::Builtin(n) if n == "general" => DIGEST.parse().unwrap(),
            ArtifactRef::Builtin(_) => {
                return Err(StoreError::new(format!("artifact {r} not found")));
            }
        };
        match self.0.get(&d.to_string()) {
            Some(b) => Ok(Artifact {
                digest: d,
                contents: Arc::clone(b),
            }),
            None => Err(StoreError::new(format!("artifact {r} not found"))),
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

/// Records every series: name and labels to a value (counters and gauges)
/// or to the observations (histograms).
#[derive(Default)]
struct Recorder {
    values: Mutex<BTreeMap<String, Arc<Series>>>,
}

#[derive(Default)]
struct Series {
    value: AtomicU64,
    observed: Mutex<Vec<f64>>,
}

impl Counter for Series {
    fn inc_by(&self, v: u64) {
        self.value.fetch_add(v, Ordering::Relaxed);
    }
}
impl Gauge for Series {
    fn set(&self, v: f64) {
        self.value.store(v.to_bits(), Ordering::Relaxed);
    }
}
impl Histogram for Series {
    fn observe(&self, v: f64) {
        self.observed.lock().unwrap().push(v);
    }
}

fn series_name(name: &str, labels: &[(&str, &str)]) -> String {
    let l: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{name}{{{}}}", l.join(","))
}

impl Recorder {
    fn series(&self, name: &str, labels: &[(&str, &str)]) -> Arc<Series> {
        Arc::clone(
            self.values
                .lock()
                .unwrap()
                .entry(series_name(name, labels))
                .or_default(),
        )
    }
    fn counter_value(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        self.series(name, labels).value.load(Ordering::Relaxed)
    }
    fn names(&self) -> Vec<String> {
        self.values.lock().unwrap().keys().cloned().collect()
    }
}

impl MetricsRegistry for Recorder {
    fn counter(
        &self,
        n: &str,
        _: &str,
        l: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError> {
        Ok(self.series(n, l))
    }
    fn gauge(&self, n: &str, _: &str, l: &[(&str, &str)]) -> Result<Arc<dyn Gauge>, MetricsError> {
        Ok(self.series(n, l))
    }
    fn histogram(
        &self,
        n: &str,
        _: &str,
        l: &[(&str, &str)],
        buckets: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError> {
        assert!(buckets.windows(2).all(|w| w[0] < w[1]));
        Ok(self.series(n, l))
    }
}

struct Env {
    deps: EngineDeps,
    metrics: Arc<Recorder>,
}

fn env() -> Env {
    let mut files = BTreeMap::new();
    files.insert(DIGEST.to_owned(), Arc::from(fixture("valid/tiny.swm")));
    files.insert(
        "1".repeat(64),
        Arc::from(fixture("invalid/golden-off-tolerance.swm")),
    );
    files.insert(
        PREFILTER_2_DIGEST.to_owned(),
        Arc::from(fixture("valid/prefilter-2.swm")),
    );
    files.insert(
        FORMAT_2_DIGEST.to_owned(),
        Arc::from(fixture("valid/format-2.swm")),
    );
    let metrics = Arc::new(Recorder::default());
    Env {
        deps: EngineDeps {
            state: Arc::new(NoState),
            artifacts: Arc::new(Store(files)),
            metrics: Arc::clone(&metrics) as Arc<dyn MetricsRegistry>,
            span: tracing::Span::none(),
        },
        metrics,
    }
}

fn spec(extra: Value) -> Value {
    let mut s = json!({"model": format!("sha256:{DIGEST}"), "runtime": {"workers": 1}});
    for (k, v) in extra.as_object().unwrap() {
        s[k] = v.clone();
    }
    s
}

fn build(env: &Env, extra: Value) -> Arc<dyn Engine> {
    MlFactory.build(&spec(extra), &env.deps).unwrap()
}

fn build_err(env: &Env, s: Value) -> ConfigError {
    match MlFactory.build(&s, &env.deps) {
        Ok(_) => panic!("built"),
        Err(e) => e,
    }
}

fn pct(v: &[u8]) -> String {
    v.iter()
        .map(|&b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// A GET with query parameters (name, decoded value) and headers.
fn tx(query: &[(&str, &[u8])], headers: &[(&str, &str)]) -> Transaction {
    let q: Vec<String> = query
        .iter()
        .map(|(n, v)| format!("{n}={}", pct(v)))
        .collect();
    let target = format!("/search?{}", q.join("&"));
    let mut r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::from(target),
        HttpVersion::Http11,
    );
    r.headers = headers
        .iter()
        .map(|(n, v)| Header {
            name: Bytes::from(n.to_string()),
            value: Bytes::from(v.to_string()),
        })
        .collect();
    Transaction::new(
        TransactionId::from_bytes([7; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        r,
    )
}

/// The headers phase, then `observe` as the pipeline calls it after the
/// verdict.
async fn inspect(e: &Arc<dyn Engine>, t: &Transaction) -> Decision {
    let mut cx = EngineCx::new(Instant::now() + Duration::from_secs(5), &[]);
    let d = e.inspect(Phase::RequestHeaders, t, &mut cx).await.unwrap();
    e.observe(t, &allowed(), &mut cx).await;
    d
}

fn allowed() -> Outcome {
    Outcome::new(Action::Allow, None, None, None)
}

fn windows_observed(m: &Recorder) -> Vec<f64> {
    m.series("shrike_ml_windows_per_request", &[])
        .observed
        .lock()
        .unwrap()
        .clone()
}

fn fields(m: &Recorder, outcome: &str) -> u64 {
    m.counter_value("shrike_ml_fields_total", &[("outcome", outcome)])
}

fn finding_classes(d: &Decision) -> Vec<&str> {
    d.findings.iter().map(Finding::class).collect()
}

/// `builtin:` loads through the store like `sha256:` (C6 check 1 is the
/// store's).
#[tokio::test]
async fn builds_from_a_builtin_reference() {
    let env = env();
    let e = build(&env, json!({"model": "builtin:general"}));
    assert_eq!(e.health(), Health::Ready);
}

#[tokio::test]
async fn builds_with_metrics_and_health() {
    let env = env();
    let e = build(&env, json!({}));
    assert_eq!(e.health(), Health::Ready);
    assert!(e.phases().contains(Phase::RequestHeaders));
    assert!(e.phases().contains(Phase::RequestBody));
    // `log`: observe records the windows of the whole request.
    assert!(e.phases().contains(Phase::Log));
    let info = env.metrics.series(
        "shrike_ml_model_info",
        &[
            ("name", "fixture"),
            ("version", "0.1.0"),
            ("digest", &format!("sha256:{DIGEST}")),
            ("gates_passed", "false"),
            ("prefilter_version", "1"),
        ],
    );
    assert_eq!(f64::from_bits(info.value.load(Ordering::Relaxed)), 1.0);
    let names = env.metrics.names();
    for n in [
        "shrike_ml_fields_total{outcome=prefiltered}",
        "shrike_ml_fields_total{outcome=cached}",
        "shrike_ml_fields_total{outcome=scored}",
        "shrike_ml_windows_per_request{}",
        "shrike_ml_inference_duration_seconds{}",
    ] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
}

/// The engine applies the bundle's prefilter version (C6): the fixture
/// bundle has version 1 and scores the plain path `/search`; the same model
/// with version 2 clears it. Everything else is cleared by both.
#[tokio::test]
async fn applies_the_bundles_prefilter_version() {
    let t = tx(&[("page", b"2")], &[]);
    let env1 = env();
    let e1 = build(&env1, json!({}));
    inspect(&e1, &t).await;
    assert_eq!(fields(&env1.metrics, "scored"), 1);
    assert_eq!(fields(&env1.metrics, "prefiltered"), 2);

    let env2 = env();
    let e2 = build(
        &env2,
        json!({"model": format!("sha256:{PREFILTER_2_DIGEST}")}),
    );
    let d = inspect(&e2, &t).await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert!(
        env2.metrics
            .names()
            .iter()
            .any(|n| n.starts_with("shrike_ml_model_info{") && n.contains("prefilter_version=2")),
        "{:?}",
        env2.metrics.names()
    );
    assert_eq!(fields(&env2.metrics, "scored"), 0);
    assert_eq!(fields(&env2.metrics, "prefiltered"), 3);

    // A path that is not plain is still scored with version 2.
    let r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::from_static(b"/a/%2e%2e/etc/passwd"),
        HttpVersion::Http11,
    );
    let t = Transaction::new(
        TransactionId::from_bytes([8; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        r,
    );
    inspect(&e2, &t).await;
    assert_eq!(fields(&env2.metrics, "scored"), 1);
}

#[tokio::test]
async fn benign_request_passes() {
    let env = env();
    let e = build(&env, json!({}));
    let t = tx(
        &[
            ("q", b"red shoes size 42"),
            ("page", b"2"),
            ("sort", b"price-asc"),
        ],
        &[("User-Agent", "Mozilla/5.0 Firefox/128.0")],
    );
    let d = inspect(&e, &t).await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert_eq!(d.reason.as_str(), "ml.benign");
    assert!(d.findings.is_empty(), "{:?}", d.findings);
    assert!(d.score.get() < 0.5, "{}", d.score.get());
    assert!(!d.has_tag(Decision::PARTIAL_INSPECTION));
    // page and sort (and their names q, page, sort) are cleared by the
    // prefilter; the path, q and the user agent are scored.
    assert!(fields(&env.metrics, "prefiltered") >= 5);
    assert_eq!(fields(&env.metrics, "scored"), 3);
    let windows = env
        .metrics
        .series("shrike_ml_windows_per_request", &[])
        .observed
        .lock()
        .unwrap()
        .clone();
    assert_eq!(windows, [3.0]);
    let durations = env
        .metrics
        .series("shrike_ml_inference_duration_seconds", &[])
        .observed
        .lock()
        .unwrap()
        .len();
    assert_eq!(durations, 1, "one batch per request");
}

#[tokio::test]
async fn attack_is_a_finding_and_blocks_at_medium() {
    let env = env();
    let e = build(&env, json!({}));
    let t = tx(&[("q", b"<script>alert(1)</script>"), ("id", b"7")], &[]);
    let d = inspect(&e, &t).await;
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.reason.as_str(), "ml.xss");
    assert!(d.score.get() >= 0.9);
    assert_eq!(d.findings.len(), 1);
    let f = &d.findings[0];
    assert_eq!(f.class(), "xss");
    assert_eq!(
        f.field(),
        &FieldRef::new(LocationKind::Query, &b"q"[..]).unwrap()
    );
    assert_eq!(f.range(), 0..25);
    assert!(!d.message().contains("script"), "{}", d.message());
}

#[tokio::test]
async fn every_field_at_or_above_detect_is_a_finding() {
    let env = env();
    // detect 0.3: attacks are findings, plain text is not.
    let e = build(&env, json!({"sensitivity": "high"}));
    let t = tx(
        &[
            ("a", b"1' OR '1'='1"),
            ("b", b"plain words here"),
            ("c", b"{{7*7}}"),
        ],
        &[],
    );
    let d = inspect(&e, &t).await;
    assert_eq!(finding_classes(&d), ["sqli", "ssti"]);
    assert_eq!(d.verdict, Verdict::Block);
    // The reason is the class of the highest field.
    let top = d
        .findings
        .iter()
        .max_by(|a, b| a.score().cmp(&b.score()))
        .unwrap();
    assert_eq!(d.reason.as_str(), format!("ml.{}", top.class()));
    assert_eq!(d.score, top.score());
}

#[tokio::test]
async fn sensitivities_pick_the_manifest_thresholds() {
    let env = env();
    for (s, detect, block) in [("low", 0.8, 0.95), ("medium", 0.5, 0.9), ("high", 0.3, 0.7)] {
        let e = MlFactory
            .build(&spec(json!({"sensitivity": s})), &env.deps)
            .unwrap();
        // The thresholds show in behaviour: a detect threshold just above
        // the plain-text score range is crossed only by attacks.
        let t = tx(&[("q", b"<b>")], &[]);
        let d = inspect(&e, &t).await;
        let score = d.findings.first().map(|f| f.score().get()).unwrap_or(0.0);
        assert!(score >= detect, "{s}: {score} below detect {detect}");
        assert_eq!(d.verdict == Verdict::Block, score >= block, "{s}");
    }
}

#[tokio::test]
async fn explicit_thresholds_replace_the_manifest() {
    let env = env();
    // Nothing reaches 0.999999: no finding, no block, even for an attack.
    let e = build(
        &env,
        json!({"thresholds": {"detect": 0.999999, "block": 1.0}}),
    );
    let d = inspect(&e, &tx(&[("q", b"<script>x</script>")], &[])).await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert!(d.findings.is_empty());
    assert_eq!(d.reason.as_str(), "ml.benign");
    // Everything scored is a finding and blocks.
    let e = build(&env, json!({"thresholds": {"detect": 0.0, "block": 0.01}}));
    let d = inspect(&e, &tx(&[("q", b"plain words")], &[])).await;
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.findings.len(), 2, "path and q: {:?}", finding_classes(&d));
}

#[tokio::test]
async fn cache_scores_repeated_values_once() {
    let env = env();
    let e = build(&env, json!({}));
    let t = tx(&[("a", b"same value here"), ("b", b"same value here")], &[]);
    let first = inspect(&e, &t).await;
    // Within one request the second copy is not scored again.
    assert_eq!(fields(&env.metrics, "scored"), 2, "path and a");
    assert_eq!(fields(&env.metrics, "cached"), 1);
    let second = inspect(&e, &t).await;
    assert_eq!(fields(&env.metrics, "scored"), 2, "nothing new to score");
    assert_eq!(fields(&env.metrics, "cached"), 4);
    assert_eq!(first, second, "a cache hit never changes a decision");
    // The same bytes in another location class are another key.
    let h = tx(&[], &[("X-Note", "same value here")]);
    inspect(&e, &h).await;
    assert_eq!(fields(&env.metrics, "scored"), 3);
    // A new instance starts with an empty cache.
    let e2 = build(&env, json!({}));
    inspect(&e2, &t).await;
    assert_eq!(fields(&env.metrics, "scored"), 5);
}

/// Bundle format 2 (field-aware input): the field's name is part of the
/// model input and of the cache key. The fixture model reacts to `;` (its
/// cmdi marker), so a benign value under a name with `;` scores high.
#[tokio::test]
async fn format_2_scores_each_value_with_its_name() {
    let env2 = env();
    let e = build(&env2, json!({"model": format!("sha256:{FORMAT_2_DIGEST}")}));
    let t = tx(
        &[("title", b"list all items"), ("run;cmd", b"list all items")],
        &[],
    );
    // The query values' findings: (name, class).
    let values = |d: &Decision| -> Vec<(Vec<u8>, String)> {
        d.findings
            .iter()
            .filter(|f| f.field().kind() == LocationKind::Query)
            .map(|f| (f.field().name().to_vec(), f.class().to_owned()))
            .collect()
    };
    let d = inspect(&e, &t).await;
    // One value under two names: two keys, both scored, only the second
    // is a finding. (The name `run;cmd` is also a `query_name` field.)
    assert_eq!(
        fields(&env2.metrics, "scored"),
        4,
        "path, title, run;cmd and its query_name"
    );
    assert_eq!(fields(&env2.metrics, "cached"), 0);
    assert_eq!(values(&d), [(b"run;cmd".to_vec(), "cmdi".to_owned())]);
    // Repeated, all come from the cache, with the same decision.
    assert_eq!(inspect(&e, &t).await, d);
    assert_eq!(fields(&env2.metrics, "scored"), 4);
    assert_eq!(fields(&env2.metrics, "cached"), 4);
    // Header names share a slot whatever their case (C5 lowercases them).
    let h = |n: &str| tx(&[], &[(n, "same value here")]);
    inspect(&e, &h("X-Note")).await;
    assert_eq!(fields(&env2.metrics, "scored"), 5, "path is cached");
    inspect(&e, &h("x-note")).await;
    assert_eq!(fields(&env2.metrics, "scored"), 5);
    inspect(&e, &h("X-Other")).await;
    assert_eq!(fields(&env2.metrics, "scored"), 6);
    // In format 1 the value is benign under either name: format 1 never
    // sees names.
    let env1 = env();
    let e1 = build(&env1, json!({}));
    assert_eq!(values(&inspect(&e1, &t).await), []);
}

#[tokio::test]
async fn without_cache_scores_every_request_again() {
    // The replay instance (ml-replay, W11): no score carries over between
    // requests, so a request's score does not depend on what came before.
    let env = env();
    let e: Arc<dyn Engine> = Arc::new(
        MlEngine::build(&spec(json!({})), &env.deps)
            .unwrap()
            .without_cache(),
    );
    let t = tx(&[("a", b"same value here"), ("b", b"same value here")], &[]);
    let first = inspect(&e, &t).await;
    assert_eq!(fields(&env.metrics, "scored"), 2, "path and a");
    // Within one request the second copy is still scored once (SameAs).
    assert_eq!(fields(&env.metrics, "cached"), 1);
    let second = inspect(&e, &t).await;
    assert_eq!(
        fields(&env.metrics, "scored"),
        4,
        "scored again: no cache across requests"
    );
    assert_eq!(
        fields(&env.metrics, "cached"),
        2,
        "only the copy within the request"
    );
    assert_eq!(first, second, "the same request gets the same decision");
}

#[tokio::test]
async fn window_budget_flags_partial_inspection() {
    let env = env();
    let e = build(&env, json!({"max_windows": 2}));
    // The path and a use the two windows; b and c are not scored.
    let t = tx(
        &[
            ("a", b"one value"),
            ("b", b"two value"),
            ("c", b"three value"),
        ],
        &[],
    );
    let d = inspect(&e, &t).await;
    assert!(d.has_tag(Decision::PARTIAL_INSPECTION));
    assert_eq!(d.reason.as_str(), "ml.budget");
    assert_eq!(d.verdict, Verdict::Pass);
    assert_eq!(d.score.get(), 0.5, "the medium detect threshold");
    assert_eq!(d.findings.len(), 1);
    let f = &d.findings[0];
    assert_eq!(f.class(), Finding::BUDGET_CLASS);
    assert_eq!(
        f.field(),
        &FieldRef::new(LocationKind::Query, &b"b"[..]).unwrap()
    );
    assert_eq!(f.range(), 0..0);
    assert_eq!(f.score().get(), 0.5);
    assert!(d.is_detection());
}

#[tokio::test]
async fn a_detection_keeps_its_reason_over_the_budget() {
    let env = env();
    // Every attack is a detection, none blocks.
    let e = build(
        &env,
        json!({"max_windows": 2, "thresholds": {"detect": 0.5, "block": 0.999999}}),
    );
    let t = tx(&[("a", b"<b>"), ("b", b"two value"), ("c", b"x y")], &[]);
    let d = inspect(&e, &t).await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert_eq!(
        d.reason.as_str(),
        "ml.xss",
        "block class > detect class > budget > benign"
    );
    assert!(
        d.message()
            .starts_with("xss detected in 1 field; window budget of 2 exceeded"),
        "{}",
        d.message()
    );
    assert!(d.has_tag(Decision::PARTIAL_INSPECTION));
    assert_eq!(finding_classes(&d), ["xss", "budget"]);
    assert!(d.score.get() > 0.5);
}

#[tokio::test]
async fn budget_never_hides_a_block() {
    let env = env();
    let e = build(&env, json!({"max_windows": 2}));
    let t = tx(
        &[("a", b"<script>"), ("b", b"two value"), ("c", b"x y")],
        &[],
    );
    let d = inspect(&e, &t).await;
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.reason.as_str(), "ml.xss");
    assert!(d.has_tag(Decision::PARTIAL_INSPECTION));
    assert_eq!(finding_classes(&d), ["xss", "budget"]);
}

#[tokio::test]
async fn a_field_cut_by_the_budget_is_scored_on_its_first_windows_and_not_cached() {
    let env = env();
    let e = build(&env, json!({"max_windows": 3, "locations": ["query"]}));
    // 1000 bytes: 5 windows; the marker is in the last one only.
    let mut v = b"word ".repeat(199);
    v.extend_from_slice(b"x<b>!");
    assert_eq!(v.len(), 1000);
    let long = &v[..];
    let t = tx(&[("a", long)], &[]);
    let d = inspect(&e, &t).await;
    assert!(d.has_tag(Decision::PARTIAL_INSPECTION));
    assert_eq!(finding_classes(&d), ["budget"], "the marker was not scored");
    inspect(&e, &t).await;
    assert_eq!(
        fields(&env.metrics, "scored"),
        2,
        "scored again: not cached"
    );
    // With the default budget the last window is scored: the field's score
    // is its worst window, and the finding's range is that window.
    let e = build(&env, json!({"locations": ["query"]}));
    let d = inspect(&e, &t).await;
    assert_eq!(finding_classes(&d), ["xss"]);
    assert_eq!(d.findings[0].range(), 768..1000);
}

#[tokio::test]
async fn long_fields_use_the_first_and_last_four_windows() {
    let env = env();
    let e = build(&env, json!({"locations": ["query"]}));
    // 4000 bytes: 21 windows, 8 scored. A marker in the middle is not seen,
    // one at the end is.
    let mut middle = vec![b'a'; 4000];
    middle[2000] = b'<';
    middle[1999] = b' ';
    let d = inspect(&e, &tx(&[("a", &middle)], &[])).await;
    assert!(d.findings.is_empty(), "{:?}", finding_classes(&d));
    let windows = env
        .metrics
        .series("shrike_ml_windows_per_request", &[])
        .observed
        .lock()
        .unwrap()
        .clone();
    assert_eq!(windows, [8.0]);
    let mut end = vec![b'a'; 4000];
    end[3998] = b' ';
    end[3999] = b'<';
    let d = inspect(&e, &tx(&[("a", &end)], &[])).await;
    assert_eq!(finding_classes(&d), ["xss"]);
}

#[tokio::test]
async fn locations_and_excluded_fields_are_skipped() {
    let env = env();
    let e = build(&env, json!({"locations": ["header"]}));
    let d = inspect(&e, &tx(&[("q", b"<script>")], &[("X-A", "plain text")])).await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert_eq!(fields(&env.metrics, "scored"), 1, "the header only");

    let e = build(&env, json!({}));
    let excluded = [FieldRef::new(LocationKind::Query, &b"q"[..]).unwrap()];
    let mut cx = EngineCx::new(Instant::now() + Duration::from_secs(5), &excluded);
    let d = e
        .inspect(
            Phase::RequestHeaders,
            &tx(&[("q", b"<script>")], &[]),
            &mut cx,
        )
        .await
        .unwrap();
    assert_eq!(d.verdict, Verdict::Pass);
    assert!(d.findings.is_empty());
}

#[tokio::test]
async fn body_phase_scores_only_the_new_fields() {
    let env = env();
    let e = build(&env, json!({}));
    let mut t = tx(
        &[("q", b"plain words")],
        &[("Content-Type", "application/x-www-form-urlencoded")],
    );
    let mut cx_scratch = EngineCx::new(Instant::now() + Duration::from_secs(5), &[]);
    let d = e
        .inspect(Phase::RequestHeaders, &t, &mut cx_scratch)
        .await
        .unwrap();
    assert_eq!(d.verdict, Verdict::Pass);
    let after_headers = fields(&env.metrics, "scored");
    t.set_body(
        Bytes::from_static(b"comment=%3Cscript%3E"),
        BodyState::Complete,
    );
    let d = e
        .inspect(Phase::RequestBody, &t, &mut cx_scratch)
        .await
        .unwrap();
    assert!(
        windows_observed(&env.metrics).is_empty(),
        "observed after the verdict"
    );
    e.observe(&t, &allowed(), &mut cx_scratch).await;
    // One observation for the request: the path, q and the content type,
    // then the form field.
    assert_eq!(windows_observed(&env.metrics), [4.0]);
    assert_eq!(
        fields(&env.metrics, "scored"),
        after_headers + 1,
        "the form field only"
    );
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.findings[0].field().kind(), LocationKind::Form);
}

#[tokio::test]
async fn deadline() {
    let env = env();
    let past = Instant::now() - Duration::from_millis(1);
    // Nothing to score: a decision, even after the deadline.
    let e = build(&env, json!({"locations": ["query"]}));
    let mut r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::from_static(b"/a"),
        HttpVersion::Http11,
    );
    r.headers.clear();
    let quiet = Transaction::new(
        TransactionId::from_bytes([1; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        r,
    );
    let mut cx = EngineCx::new(past, &[]);
    assert!(
        e.inspect(Phase::RequestHeaders, &quiet, &mut cx)
            .await
            .is_ok()
    );
    // Inference needed: a deadline error.
    let e = build(&env, json!({}));
    let mut cx = EngineCx::new(past, &[]);
    let err = e
        .inspect(
            Phase::RequestHeaders,
            &tx(&[("q", b"some text")], &[]),
            &mut cx,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), EngineErrorKind::Deadline);
}

#[test]
fn a_full_pool_is_overloaded() {
    let env = env();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(16)
        .build()
        .unwrap();
    let e = MlFactory
        .build(
            &spec(json!({"max_windows": 256, "locations": ["query"]})),
            &env.deps,
        )
        .unwrap();
    // 256 requests at once, each with 64 distinct fields (no cache hits)
    // and 4 windows each (256 per request); one worker and a queue of 16
    // cannot take them all.
    let txs: Vec<Arc<Transaction>> = (0..256)
        .map(|r| {
            let query: Vec<(String, Vec<u8>)> = (0..64)
                .map(|i| {
                    (
                        format!("p{i}"),
                        format!("req {r} field {i} ").repeat(48).into_bytes(),
                    )
                })
                .collect();
            let q: Vec<(&str, &[u8])> = query
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_slice()))
                .collect();
            let t = tx(&q, &[]);
            let _ = t.parsed(); // parse before the burst
            Arc::new(t)
        })
        .collect();
    let results = rt.block_on(async {
        let mut set = tokio::task::JoinSet::new();
        for t in &txs {
            let e = Arc::clone(&e);
            let t = Arc::clone(t);
            set.spawn(async move {
                let mut cx = EngineCx::new(Instant::now() + Duration::from_secs(30), &[]);
                e.inspect(Phase::RequestHeaders, &t, &mut cx).await
            });
        }
        set.join_all().await
    });
    let overloaded = results
        .iter()
        .filter(|r| matches!(r, Err(e) if e.kind() == EngineErrorKind::Overloaded))
        .count();
    let ok = results.iter().filter(|r| r.is_ok()).count();
    assert!(overloaded > 0, "no request was shed: {ok} answered");
    assert!(ok >= 1, "the pool still answered some requests");
    assert_eq!(ok + overloaded, results.len(), "only overloaded errors");
    // Once the load is gone the engine answers again.
    let d = rt.block_on(inspect(&e, &tx(&[("q", b"<b>")], &[])));
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(e.health(), Health::Ready);
}

#[tokio::test]
async fn bundle_failures_are_config_errors_at_model() {
    let env = env();
    // A built-in reference goes through the store like a digest: its
    // error is the store's.
    let e = build_err(&env, json!({"model": "builtin:nope"}));
    assert_eq!(e.issues()[0].path, "/model");
    assert_eq!(
        e.issues()[0].message,
        "bundle.artifact: artifact builtin:nope not found",
        "{e}"
    );
    let missing = format!("sha256:{}", "f".repeat(64));
    let e = build_err(&env, json!({"model": missing}));
    assert_eq!(e.issues()[0].path, "/model");
    assert!(
        e.issues()[0]
            .message
            .starts_with("bundle.artifact: artifact sha256:fff"),
        "{e}"
    );
    let bad = format!("sha256:{}", "1".repeat(64));
    let e = build_err(&env, json!({"model": bad}));
    assert!(e.issues()[0].message.starts_with("bundle.golden: "), "{e}");
    // Too large by the store's size: refused before a byte is read.
    let e = build_err(&env, json!({"model": format!("sha256:{HUGE}")}));
    assert!(
        e.issues()[0]
            .message
            .starts_with("bundle.size: the bundle is 68157440 bytes"),
        "{e}"
    );
    let e = build_err(
        &env,
        json!({"model": format!("sha256:{DIGEST}"), "max_windows": 0}),
    );
    assert_eq!(e.issues()[0].path, "/max_windows");
    let schema = MlFactory.config_schema();
    assert_eq!(schema["required"], json!(["model"]));
    assert_eq!(MlFactory.kind(), "ml");
    let _ = DIGEST.parse::<Sha256Digest>().unwrap();
}

#[tokio::test]
async fn arbitrary_bytes_never_panic() {
    let env = env();
    let e = build(&env, json!({"max_windows": 64}));
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..200 {
        let len = (next() % 3000) as usize;
        let v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let d = inspect(&e, &tx(&[("v", &v), ("w", &v[..len / 3])], &[])).await;
        assert!((0.0..=1.0).contains(&d.score.get()));
    }
}
