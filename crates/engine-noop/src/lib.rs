//! Test engine with configurable delay and verdict (spec 4.2). Never shipped
//! in release packages. The internal capture package of P3 includes it, in
//! detect mode with verdict `pass` (dev-docs/packaging.md); there, anyone
//! with the API token can also set `delay_ms`, `error_rate` and `panic_rate`.
//!
//! It lets the pipeline, the protocol and the link be tested and benchmarked
//! without a real engine. Its config `spec` (every key optional):
//!
//! | Key | Default | Meaning |
//! | --- | --- | --- |
//! | `verdict` | `pass` | The fixed verdict: `pass`, `block` or `allow`. |
//! | `score` | 1.0 for `block`, else 0.0 | The score of every decision and finding. |
//! | `phases` | `[request_headers]` | Phases to declare: `request_headers`, `request_body`, `log`. |
//! | `delay_ms` | 0 | Delay before every decision. |
//! | `jitter_ms` | 0 | Extra delay, uniform from 0 to this value, per call. |
//! | `error_rate` | 0.0 | Fraction of calls that return an engine error. |
//! | `panic_rate` | 0.0 | Fraction of calls that panic (failure case 7 of spec 11.2). |
//! | `health` | `ready` | Reported health: `ready`, `degraded` or `failed`. |
//! | `marker` | none | Adds a finding for every field whose decoded value contains this string (issue #47). |
//! | `seed` | 0 | Seed of the random choices (jitter, error and panic rates). One sequence per instance, shared by all its transactions: a single-threaded run is repeatable call by call, a parallel one only in aggregate. |
//!
//! Reasons are `noop.pass`, `noop.block` and `noop.allow`. A finding has the
//! class `noop`, the configured score and the byte range of the marker's
//! first occurrence. Fields the pipeline excluded are skipped, so
//! `exclude_field` exceptions can be tested end to end.
//!
//! The delay uses a tokio timer, so the engine needs a tokio runtime with
//! the time driver, as the pipeline does. This is the one place that breaks
//! the "runtime-agnostic" rule of contract C1, and it is acceptable for a
//! test engine that is never shipped in release packages.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};
use shrike_core::{
    ConfigError, ConfigIssue, Decision, Engine, EngineCx, EngineDeps, EngineError, EngineErrorKind,
    EngineFactory, Field, Finding, Health, Phase, PhaseSet, Reason, Score, Transaction, Verdict,
    async_trait,
};

/// The engine kind.
pub const KIND: &str = "noop";

/// The class of the findings it reports.
pub const FINDING_CLASS: &str = "noop";

/// The longest marker accepted, in bytes.
pub const MAX_MARKER_BYTES: usize = 256;

/// The longest delay or jitter accepted, in milliseconds.
pub const MAX_DELAY_MS: u64 = 60_000;

const PASS: Reason = Reason::from_static("noop.pass");
const BLOCK: Reason = Reason::from_static("noop.block");
const ALLOW: Reason = Reason::from_static("noop.allow");

/// The factory of the `noop` engine kind.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFactory;

impl EngineFactory for NoopFactory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn config_schema(&self) -> Value {
        let rate = json!({"type": "number", "minimum": 0, "maximum": 1, "default": 0});
        let ms = json!({"type": "integer", "minimum": 0, "maximum": MAX_DELAY_MS, "default": 0});
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "noop engine config",
            "description": "Test engine with a fixed verdict, a delay and injected failures. Never shipped in release packages.",
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "verdict": {"enum": ["pass", "block", "allow"], "default": "pass"},
                "score": {"type": "number", "minimum": 0, "maximum": 1},
                "phases": {
                    "type": "array",
                    "items": {"enum": ["request_headers", "request_body", "log"]},
                    "uniqueItems": true,
                    "default": ["request_headers"]
                },
                "delay_ms": ms,
                "jitter_ms": ms,
                "error_rate": rate,
                "panic_rate": rate,
                "health": {"enum": ["ready", "degraded", "failed"], "default": "ready"},
                "marker": {"type": "string", "minLength": 1, "maxLength": MAX_MARKER_BYTES},
                "seed": {"type": "integer", "minimum": 0, "default": 0}
            }
        })
    }

    fn build(&self, spec: &Value, _deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        Ok(Arc::new(NoopEngine::from_spec(spec)?))
    }
}

/// An instance of the `noop` engine.
#[derive(Debug)]
pub struct NoopEngine {
    verdict: Verdict,
    score: Score,
    phases: PhaseSet,
    delay: Duration,
    jitter_ms: u64,
    error_rate: f64,
    panic_rate: f64,
    health: Health,
    marker: Option<Vec<u8>>,
    seed: u64,
    calls: AtomicU64,
}

impl NoopEngine {
    /// Validates `spec` and builds an instance. Every problem is reported,
    /// each with a JSON Pointer into `spec`.
    pub fn from_spec(spec: &Value) -> Result<Self, ConfigError> {
        let empty = Map::new();
        let map = match spec {
            Value::Object(m) => m,
            Value::Null => &empty,
            _ => return Err(ConfigError::single("", "must be an object")),
        };
        let mut issues = Vec::new();
        let mut e = NoopEngine {
            verdict: Verdict::Pass,
            score: Score::ZERO,
            phases: PhaseSet::single(Phase::RequestHeaders),
            delay: Duration::ZERO,
            jitter_ms: 0,
            error_rate: 0.0,
            panic_rate: 0.0,
            health: Health::Ready,
            marker: None,
            seed: 0,
            calls: AtomicU64::new(0),
        };
        let mut score = None;
        for (key, v) in map {
            let path = format!("/{key}");
            let mut bad = |message: &str| {
                issues.push(ConfigIssue {
                    path: path.clone(),
                    message: message.to_owned(),
                });
            };
            match key.as_str() {
                "verdict" => match v.as_str() {
                    Some("pass") => e.verdict = Verdict::Pass,
                    Some("block") => e.verdict = Verdict::Block,
                    Some("allow") => e.verdict = Verdict::Allow,
                    _ => bad("must be one of pass, block, allow"),
                },
                "score" => match v.as_f64().map(Score::new) {
                    Some(Ok(s)) => score = Some(s),
                    _ => bad("must be a number from 0 to 1"),
                },
                "phases" => match parse_phases(v) {
                    Some(p) => e.phases = p,
                    None => bad(
                        "must be an array of distinct phases: request_headers, request_body, log",
                    ),
                },
                "delay_ms" => match v.as_u64().filter(|ms| *ms <= MAX_DELAY_MS) {
                    Some(ms) => e.delay = Duration::from_millis(ms),
                    None => bad("must be an integer from 0 to 60000"),
                },
                "jitter_ms" => match v.as_u64().filter(|ms| *ms <= MAX_DELAY_MS) {
                    Some(ms) => e.jitter_ms = ms,
                    None => bad("must be an integer from 0 to 60000"),
                },
                "error_rate" | "panic_rate" => match v.as_f64().filter(|r| (0.0..=1.0).contains(r))
                {
                    Some(r) if key == "error_rate" => e.error_rate = r,
                    Some(r) => e.panic_rate = r,
                    None => bad("must be a number from 0 to 1"),
                },
                "health" => match v.as_str() {
                    Some("ready") => e.health = Health::Ready,
                    Some("degraded") => {
                        e.health = Health::Degraded {
                            reason: Cow::Borrowed("degraded by config"),
                        }
                    }
                    Some("failed") => {
                        e.health = Health::Failed {
                            reason: Cow::Borrowed("failed by config"),
                        }
                    }
                    _ => bad("must be one of ready, degraded, failed"),
                },
                "marker" => match v.as_str() {
                    Some(m) if !m.is_empty() && m.len() <= MAX_MARKER_BYTES => {
                        e.marker = Some(m.as_bytes().to_vec());
                    }
                    _ => bad("must be a string of 1 to 256 bytes"),
                },
                "seed" => match v.as_u64() {
                    Some(s) => e.seed = s,
                    None => bad("must be a non-negative integer"),
                },
                _ => bad("unknown key"),
            }
        }
        if !issues.is_empty() {
            return Err(ConfigError::new(issues));
        }
        e.score = score.unwrap_or(if e.verdict == Verdict::Block {
            Score::ONE
        } else {
            Score::ZERO
        });
        Ok(e)
    }

    /// The next random number in `[0, 1)`: SplitMix64 over a per-instance
    /// call counter, so a given seed always gives the same sequence.
    fn next_random(&self) -> f64 {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let mut z = self
            .seed
            .wrapping_add(n.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        (z >> 11) as f64 / (1u64 << 53) as f64
    }

    fn decision(&self) -> Decision {
        let reason = match self.verdict {
            Verdict::Block => BLOCK,
            Verdict::Allow => ALLOW,
            _ => PASS,
        };
        Decision::new(
            self.verdict,
            self.score,
            reason,
            "fixed verdict of the noop engine",
        )
    }
}

fn parse_phases(v: &Value) -> Option<PhaseSet> {
    let mut set = PhaseSet::EMPTY;
    for p in v.as_array()? {
        let phase = match p.as_str()? {
            "request_headers" => Phase::RequestHeaders,
            "request_body" => Phase::RequestBody,
            "log" => Phase::Log,
            _ => return None,
        };
        if set.contains(phase) {
            return None;
        }
        set = set.with(phase);
    }
    Some(set)
}

/// The findings for `marker`: one per field not excluded by `cx` whose
/// decoded value contains it, ranged over the first occurrence.
pub fn marker_findings(
    fields: &[Field],
    marker: &[u8],
    score: Score,
    cx: &EngineCx<'_>,
) -> Vec<Finding> {
    fields
        .iter()
        .filter(|f| !cx.is_excluded(f))
        .filter_map(|f| {
            let at = f.decoded.windows(marker.len()).position(|w| w == marker)?;
            Finding::new(f.field_ref(), FINDING_CLASS, score, at..at + marker.len()).ok()
        })
        .collect()
}

#[async_trait]
impl Engine for NoopEngine {
    fn phases(&self) -> PhaseSet {
        self.phases
    }

    async fn inspect(
        &self,
        _phase: Phase,
        tx: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        let mut delay = self.delay;
        if self.jitter_ms > 0 {
            let extra = (self.next_random() * (self.jitter_ms + 1) as f64) as u64;
            delay += Duration::from_millis(extra.min(self.jitter_ms));
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if self.panic_rate > 0.0 && self.next_random() < self.panic_rate {
            panic!("noop engine: injected panic");
        }
        if self.error_rate > 0.0 && self.next_random() < self.error_rate {
            return Err(EngineError::new(
                EngineErrorKind::Internal,
                "noop engine: injected error",
            ));
        }
        let mut d = self.decision();
        if let Some(marker) = &self.marker {
            d.findings = marker_findings(tx.parsed().fields(), marker, self.score, cx);
        }
        Ok(d)
    }

    fn health(&self) -> Health {
        self.health.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use shrike_core::{Bytes, FieldRef, LocationKind};

    use super::*;

    fn build(spec: Value) -> Result<NoopEngine, ConfigError> {
        NoopEngine::from_spec(&spec)
    }

    #[test]
    fn defaults() {
        for spec in [json!({}), Value::Null] {
            let e = NoopEngine::from_spec(&spec).unwrap();
            assert_eq!(e.verdict, Verdict::Pass);
            assert_eq!(e.score, Score::ZERO);
            assert_eq!(e.phases, PhaseSet::single(Phase::RequestHeaders));
            assert_eq!(e.delay, Duration::ZERO);
            assert_eq!(e.health(), Health::Ready);
            assert!(e.marker.is_none());
            let d = e.decision();
            assert_eq!(d.reason.as_str(), "noop.pass");
            assert_eq!(d.reason.engine(), KIND);
        }
    }

    #[test]
    fn full_config() {
        let e = build(json!({
            "verdict": "block", "score": 0.5, "phases": ["request_body", "log"],
            "delay_ms": 3, "jitter_ms": 2, "error_rate": 0.25, "panic_rate": 0.5,
            "health": "degraded", "marker": "EVIL", "seed": 9
        }))
        .unwrap();
        assert_eq!(e.verdict, Verdict::Block);
        assert_eq!(e.score.get(), 0.5);
        assert_eq!(
            e.phases,
            PhaseSet::single(Phase::RequestBody).with(Phase::Log)
        );
        assert_eq!(e.delay, Duration::from_millis(3));
        assert_eq!(
            (e.jitter_ms, e.error_rate, e.panic_rate, e.seed),
            (2, 0.25, 0.5, 9)
        );
        assert!(matches!(e.health(), Health::Degraded { .. }));
        assert_eq!(e.marker.as_deref(), Some(&b"EVIL"[..]));
        assert_eq!(
            build(json!({"verdict": "block"})).unwrap().score,
            Score::ONE
        );
        assert_eq!(
            build(json!({"verdict": "allow"}))
                .unwrap()
                .decision()
                .reason
                .as_str(),
            "noop.allow"
        );
        assert!(matches!(
            build(json!({"health": "failed"})).unwrap().health(),
            Health::Failed { .. }
        ));
        assert_eq!(
            build(json!({"phases": []})).unwrap().phases,
            PhaseSet::EMPTY
        );
    }

    #[test]
    fn invalid_configs_name_every_key() {
        let err = build(json!({
            "verdict": "maybe", "score": 2, "phases": ["log", "log"], "delay_ms": -1,
            "jitter_ms": 60001, "error_rate": 1.5, "panic_rate": "x", "health": "ok",
            "marker": "", "seed": -3, "bogus": 1
        }))
        .unwrap_err();
        let mut paths: Vec<&str> = err.issues().iter().map(|i| i.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "/bogus",
                "/delay_ms",
                "/error_rate",
                "/health",
                "/jitter_ms",
                "/marker",
                "/panic_rate",
                "/phases",
                "/score",
                "/seed",
                "/verdict"
            ]
        );
        assert!(err.to_string().contains("spec/bogus: unknown key"), "{err}");
        assert!(build(json!([])).is_err());
        assert!(build(json!({"phases": ["response_body"]})).is_err());
        assert!(build(json!({"marker": "x".repeat(257)})).is_err());
    }

    #[test]
    fn factory_and_schema() {
        let f = NoopFactory;
        assert_eq!(f.kind(), "noop");
        assert!(shrike_core::is_valid_engine_kind(f.kind()));
        assert!(!f.version().is_empty());
        let schema = f.config_schema();
        assert_eq!(schema["additionalProperties"], false);
        let keys: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
        for key in [
            "verdict",
            "score",
            "phases",
            "delay_ms",
            "jitter_ms",
            "error_rate",
            "panic_rate",
            "health",
            "marker",
            "seed",
        ] {
            assert!(
                keys.iter().any(|k| *k == key),
                "{key} missing from the schema"
            );
        }
    }

    #[test]
    fn random_is_repeatable_and_in_range() {
        let a = build(json!({"seed": 1})).unwrap();
        let b = build(json!({"seed": 1})).unwrap();
        let c = build(json!({"seed": 2})).unwrap();
        let xs: Vec<f64> = (0..1000).map(|_| a.next_random()).collect();
        let ys: Vec<f64> = (0..1000).map(|_| b.next_random()).collect();
        let zs: Vec<f64> = (0..1000).map(|_| c.next_random()).collect();
        assert_eq!(xs, ys);
        assert_ne!(xs, zs);
        assert!(xs.iter().all(|x| (0.0..1.0).contains(x)));
        let mean = xs.iter().sum::<f64>() / xs.len() as f64;
        assert!((0.4..0.6).contains(&mean), "{mean}");
    }

    fn field(kind: LocationKind, name: &'static str, decoded: &'static str) -> Field {
        Field {
            kind,
            name: Bytes::from_static(name.as_bytes()),
            raw: Bytes::from_static(decoded.as_bytes()),
            decoded: Bytes::from_static(decoded.as_bytes()),
        }
    }

    #[test]
    fn marker_findings_skip_excluded_fields() {
        let fields = [
            field(LocationKind::Path, "", "/a/EVIL"),
            field(LocationKind::Query, "q", "xEVILyEVIL"),
            field(LocationKind::Query, "clean", "nothing"),
            field(LocationKind::Header, "X-Test", "EVIL"),
        ];
        let excluded = [FieldRef::new(LocationKind::Header, &b"x-test"[..]).unwrap()];
        let cx = EngineCx::new(Instant::now(), &excluded);
        let found = marker_findings(&fields, b"EVIL", Score::ONE, &cx);
        let got: Vec<_> = found
            .iter()
            .map(|f| {
                (
                    f.field().kind(),
                    f.field().name().clone(),
                    f.range(),
                    f.class(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (LocationKind::Path, Bytes::new(), 3..7, "noop"),
                (LocationKind::Query, Bytes::from_static(b"q"), 1..5, "noop"),
            ]
        );
    }
}
