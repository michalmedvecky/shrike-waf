//! The `ml` engine kind: factory, instances and the scoring path (spec 9.1).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;
use shrike_core::prefilter::Prefilter;
use shrike_core::window::{NameSlot, windows};
use shrike_core::{
    ConfigError, Counter, Decision, Engine, EngineCx, EngineDeps, EngineError, EngineErrorKind,
    EngineFactory, Field, Finding, Health, Histogram, Outcome, Phase, PhaseSet, Reason, Score,
    Transaction, Verdict, async_trait,
};

use crate::bundle::{self, BundleError, CLASSES, Code, Format, ThresholdPair};
use crate::cache::{CAPACITY, FieldScore, Key, ScoreCache};
use crate::config::{MlConfig, ThresholdChoice};
use crate::pool::{Full, JobError, Pool};
use crate::session::CLASS_COUNT;

/// The engine kind.
pub const KIND: &str = "ml";

/// Buckets of `shrike_ml_windows_per_request` (C8).
pub const WINDOW_BUCKETS: [f64; 6] = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0];

/// Buckets for durations, seconds (C8, spec 6.8: 50 µs to 100 ms).
pub const DURATION_BUCKETS: [f64; 11] = [
    0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1,
];

const BENIGN: Reason = Reason::from_static("ml.benign");
const BUDGET: Reason = Reason::from_static("ml.budget");
const CLASS_REASONS: [Reason; 8] = [
    Reason::from_static("ml.benign"),
    Reason::from_static("ml.sqli"),
    Reason::from_static("ml.xss"),
    Reason::from_static("ml.cmdi"),
    Reason::from_static("ml.traversal"),
    Reason::from_static("ml.ssti"),
    Reason::from_static("ml.xxe"),
    Reason::from_static("ml.other_attack"),
];

/// The factory of the `ml` engine kind.
#[derive(Debug, Default, Clone, Copy)]
pub struct MlFactory;

impl EngineFactory for MlFactory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn config_schema(&self) -> Value {
        crate::config::schema()
    }

    fn build(&self, spec: &Value, deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        Ok(Arc::new(MlEngine::build(spec, deps)?))
    }
}

/// The engine's series (spec 9.6, C8).
struct Metrics {
    prefiltered: Arc<dyn Counter>,
    cached: Arc<dyn Counter>,
    scored: Arc<dyn Counter>,
    windows: Arc<dyn Histogram>,
    _model_info: Arc<dyn shrike_core::Gauge>,
}

/// An instance of the `ml` engine: one model, one cache, one worker pool.
pub struct MlEngine {
    config: MlConfig,
    /// The bundle's prefilter version (C6).
    prefilter: Prefilter,
    /// The bundle's format: the model's input and the cache key.
    format: Format,
    thresholds: ThresholdPair,
    cache: ScoreCache,
    /// False only for replays (`without_cache`).
    use_cache: bool,
    pool: Pool,
    metrics: Metrics,
}

impl std::fmt::Debug for MlEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlEngine")
            .field("prefilter", &self.prefilter)
            .field("format", &self.format)
            .field("thresholds", &self.thresholds)
            .field("max_windows", &self.config.max_windows)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

fn metrics_error(e: shrike_core::MetricsError) -> ConfigError {
    ConfigError::single("", format!("registering the engine's metrics failed: {e}"))
}

impl MlEngine {
    /// Validates `spec`, opens and checks the bundle (contract C6), starts
    /// the workers and registers the metrics.
    pub fn build(spec: &Value, deps: &EngineDeps) -> Result<MlEngine, ConfigError> {
        let config = MlConfig::parse(spec)?;
        // C6 check 1 is the store's: it opens `sha256:` and `builtin:`
        // references alike and checks the digest (a builtin's against the
        // packaged list); the engine never trusts a packaged file itself.
        // Check 2 before the bytes are read, when the store knows the size.
        match deps.artifacts.size(&config.model) {
            Ok(Some(n)) if n > bundle::MAX_BUNDLE_BYTES as u64 => {
                return Err(BundleError::new(
                    Code::Size,
                    format!(
                        "the bundle is {n} bytes, at most {} are allowed",
                        bundle::MAX_BUNDLE_BYTES
                    ),
                )
                .into_config_error());
            }
            Ok(_) => {}
            Err(e) => {
                return Err(BundleError::new(Code::Artifact, e.message()).into_config_error());
            }
        }
        let artifact = deps
            .artifacts
            .open(&config.model)
            .map_err(|e| BundleError::new(Code::Artifact, e.message()).into_config_error())?;
        let digest = artifact.digest;
        let workers = config.workers.resolve();
        let start = Instant::now();
        let loaded =
            bundle::load(&artifact.contents, workers).map_err(BundleError::into_config_error)?;
        // C6: drop the bundle bytes once the sessions are built and the
        // golden vectors passed.
        drop(artifact);
        let manifest = loaded.manifest;
        let thresholds = match config.thresholds {
            ThresholdChoice::Sensitivity(s) => s.pick(&manifest.thresholds),
            ThresholdChoice::Explicit(p) => p,
        };
        let m = &deps.metrics;
        let fields = |outcome: &str| {
            m.counter(
                "shrike_ml_fields_total",
                "Fields by how the ML engine handled them.",
                &[("outcome", outcome)],
            )
        };
        let digest_label = format!("sha256:{digest}");
        let prefilter_label = manifest.prefilter.version().to_string();
        let model_info = m
            .gauge(
                "shrike_ml_model_info",
                "The model bundle an ML engine config runs; always 1.",
                &[
                    ("name", &manifest.name),
                    ("version", &manifest.version),
                    ("digest", &digest_label),
                    (
                        "gates_passed",
                        if manifest.gates_passed {
                            "true"
                        } else {
                            "false"
                        },
                    ),
                    ("prefilter_version", &prefilter_label),
                ],
            )
            .map_err(metrics_error)?;
        model_info.set(1.0);
        let metrics = Metrics {
            prefiltered: fields("prefiltered").map_err(metrics_error)?,
            cached: fields("cached").map_err(metrics_error)?,
            scored: fields("scored").map_err(metrics_error)?,
            windows: m
                .histogram(
                    "shrike_ml_windows_per_request",
                    "Windows the ML engine scored per request, over all phases (requests that needed inference).",
                    &[],
                    &WINDOW_BUCKETS,
                )
                .map_err(metrics_error)?,
            _model_info: model_info,
        };
        let inference = m
            .histogram(
                "shrike_ml_inference_duration_seconds",
                "Time of one ML inference batch.",
                &[],
                &DURATION_BUCKETS,
            )
            .map_err(metrics_error)?;
        let pool = Pool::start(loaded.sessions, inference).map_err(|e| {
            ConfigError::single(
                "/runtime/workers",
                format!("starting the inference workers failed: {e}"),
            )
        })?;
        tracing::info!(
            parent: &deps.span,
            model = %manifest.name,
            version = %manifest.version,
            line = %manifest.line,
            gates_passed = manifest.gates_passed,
            prefilter_version = manifest.prefilter.version(),
            format = manifest.format.number(),
            digest = %digest_label,
            workers,
            golden_windows = loaded.golden_windows,
            build_ms = start.elapsed().as_millis() as u64,
            "model bundle loaded"
        );
        Ok(MlEngine {
            config,
            prefilter: manifest.prefilter,
            format: manifest.format,
            thresholds,
            cache: ScoreCache::new(CAPACITY),
            use_cache: true,
            pool,
            metrics,
        })
    }

    /// The thresholds in effect.
    pub fn thresholds(&self) -> ThresholdPair {
        self.thresholds
    }

    /// The same instance with the score cache off: every field of every
    /// request is planned and scored, so a request's score and windows do
    /// not depend on the requests scored before it. For replaying recorded
    /// requests (the training pipeline's `ml-replay`, W11); the daemon
    /// always builds with the cache, whose hits never change a score.
    pub fn without_cache(mut self) -> Self {
        self.use_cache = false;
        self
    }
}

/// Per-transaction state kept between phases in `EngineCx` scratch.
#[derive(Debug, Default)]
struct Progress {
    /// Fields of the view already handled by an earlier phase. The view
    /// after the body starts with exactly the headers-only fields (C1).
    seen: usize,
    /// Windows planned so far in this transaction (the `max_windows` budget
    /// is per request).
    windows: usize,
    /// Windows that went through the model, over all phases: observed once
    /// per request as `shrike_ml_windows_per_request` (C8) in `observe`.
    scored_windows: usize,
}

/// One field to score, planned before inference.
struct Planned {
    field: usize,
    key: Key,
    /// Rows of this field's windows in the batch.
    rows: std::ops::Range<usize>,
    /// Byte ranges of those windows.
    ranges: Vec<(u32, u32)>,
    /// All of the field's windows are in the batch (cut by the budget
    /// otherwise; then it is not cached).
    complete: bool,
}

/// What became of one field.
enum FieldOutcome {
    Scored(FieldScore),
    /// Same value as an earlier field of this request.
    SameAs(usize),
}

fn score_of(p: &[f32]) -> Result<(f64, u8), EngineError> {
    if p.iter().any(|x| !x.is_finite()) {
        return Err(EngineError::new(
            EngineErrorKind::Internal,
            "the model returned a non-finite probability",
        ));
    }
    let score = (1.0 - f64::from(p[0])).clamp(0.0, 1.0);
    let mut class = 1;
    for c in 2..CLASS_COUNT {
        if p[c] > p[class] {
            class = c;
        }
    }
    Ok((score, class as u8))
}

impl MlEngine {
    fn decide(
        &self,
        fields: &[Field],
        results: &[(usize, FieldScore)],
        unscored: Option<usize>,
        skipped: usize,
    ) -> Decision {
        let ThresholdPair { detect, block } = self.thresholds;
        let best = results
            .iter()
            .max_by(|a, b| a.1.score.total_cmp(&b.1.score));
        let best_score = best.map_or(0.0, |b| b.1.score);
        let mut findings = Vec::new();
        for (i, r) in results {
            if r.score >= detect
                && let Ok(score) = Score::new(r.score)
                && let Ok(finding) = Finding::new(
                    fields[*i].field_ref(),
                    CLASSES[usize::from(r.class)],
                    score,
                    r.start as usize..r.end as usize,
                )
            {
                findings.push(finding);
            }
        }
        let verdict = if best_score >= block {
            Verdict::Block
        } else {
            Verdict::Pass
        };
        let (mut score, mut reason, mut message): (f64, Reason, Cow<'static, str>) = match best {
            Some((_, b)) if b.score >= detect => {
                let class = CLASSES[usize::from(b.class)];
                let n = findings.len();
                (
                    b.score,
                    CLASS_REASONS[usize::from(b.class)].clone(),
                    Cow::Owned(format!(
                        "{class} detected in {n} field{}",
                        if n == 1 { "" } else { "s" }
                    )),
                )
            }
            _ => (
                best_score,
                BENIGN,
                Cow::Borrowed("no field at or above the detect threshold"),
            ),
        };
        let mut tag = false;
        if let Some(first) = unscored {
            tag = true;
            if let Ok(s) = Score::new(detect)
                && let Ok(finding) =
                    Finding::new(fields[first].field_ref(), Finding::BUDGET_CLASS, s, 0..0)
            {
                findings.push(finding);
            }
            // Precedence: the class of a block, then the class of a
            // detection, then `ml.budget`, then `ml.benign`. The budget
            // finding and the tag stay either way.
            let note = format!(
                "window budget of {} exceeded: {skipped} field{} not fully scored",
                self.config.max_windows,
                if skipped == 1 { " was" } else { "s were" }
            );
            if best_score >= detect {
                message = Cow::Owned(format!("{message}; {note}"));
            } else {
                score = detect;
                reason = BUDGET;
                message = Cow::Owned(note);
            }
        }
        let mut d = Decision::new(
            verdict,
            Score::new(score).unwrap_or(Score::ZERO),
            reason,
            message,
        );
        d.findings = findings;
        if tag {
            let _ = d.add_tag(Decision::PARTIAL_INSPECTION);
        }
        d
    }
}

#[async_trait]
impl Engine for MlEngine {
    fn phases(&self) -> PhaseSet {
        // `log`: `observe` records the windows of the whole request (C8).
        PhaseSet::single(Phase::RequestHeaders)
            .with(Phase::RequestBody)
            .with(Phase::Log)
    }

    async fn inspect(
        &self,
        _phase: Phase,
        tx: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        let fields = tx.parsed().fields();
        let mut progress = cx
            .scratch_mut::<Progress>()
            .map(std::mem::take)
            .unwrap_or_default();
        let first = progress.seen.min(fields.len());
        progress.seen = fields.len();

        let mut prefiltered = 0u64;
        let mut cached = 0u64;
        let mut outcomes: Vec<(usize, FieldOutcome)> = Vec::new();
        let mut planned: Vec<Planned> = Vec::new();
        let mut in_request: HashMap<Key, usize> = HashMap::new();
        let mut tokens: Vec<i64> = Vec::new();
        let mut rows = 0usize;
        let mut unscored: Option<usize> = None;
        let mut skipped = 0usize;
        for (i, f) in fields.iter().enumerate().skip(first) {
            if !self.config.scores(f.kind) || cx.is_excluded(f) {
                continue;
            }
            if self.prefilter.clears(f.kind, &f.decoded) {
                prefiltered += 1;
                continue;
            }
            // Format 2: the field's name slot is part of the model input,
            // so of the key (field-aware-input.md); format 1 keeps its key.
            let slot = match self.format {
                Format::V1 => None,
                Format::V2 => Some(NameSlot::new(f.kind, &f.name)),
            };
            let key = match &slot {
                None => self.cache.key(f.kind, &f.decoded),
                Some(slot) => self.cache.key_v2(f.kind, slot, &f.decoded),
            };
            if let Some(hit) = self.use_cache.then(|| self.cache.get(key)).flatten() {
                cached += 1;
                outcomes.push((i, FieldOutcome::Scored(hit)));
                continue;
            }
            if let Some(&earlier) = in_request.get(&key) {
                cached += 1;
                outcomes.push((i, FieldOutcome::SameAs(earlier)));
                continue;
            }
            let ws = windows(&f.decoded);
            let total = ws.len();
            let budget = self.config.max_windows.saturating_sub(progress.windows);
            let take = total.min(budget);
            if take < total {
                unscored.get_or_insert(i);
                skipped += 1;
            }
            if take == 0 {
                continue;
            }
            let start = rows;
            let mut ranges = Vec::with_capacity(take);
            for w in ws.take(take) {
                match &slot {
                    None => tokens.extend(w.tokens(f.kind).iter().map(|&t| i64::from(t))),
                    Some(slot) => {
                        tokens.extend(w.tokens_v2(f.kind, slot).iter().map(|&t| i64::from(t)))
                    }
                }
                ranges.push((w.start() as u32, (w.start() + w.bytes().len()) as u32));
            }
            rows += take;
            progress.windows += take;
            if take == total {
                in_request.insert(key, i);
            }
            planned.push(Planned {
                field: i,
                key,
                rows: start..rows,
                ranges,
                complete: take == total,
            });
        }
        cx.set_scratch(progress);
        self.metrics.prefiltered.inc_by(prefiltered);
        self.metrics.cached.inc_by(cached);

        let mut scored: HashMap<usize, FieldScore> = HashMap::new();
        if rows > 0 {
            // C1 "Budget, not deadline": `Deadline` only once the deadline
            // has really passed, never earlier on an estimate.
            if cx.remaining().is_zero() {
                return Err(EngineError::new(
                    EngineErrorKind::Deadline,
                    "the deadline passed before inference",
                ));
            }
            debug_assert_eq!(tokens.len(), rows * self.format.sequence_length());
            let rx = self
                .pool
                .submit(tokens, rows, cx.deadline())
                .map_err(|Full| {
                    EngineError::new(
                        EngineErrorKind::Overloaded,
                        "the inference worker pool is full",
                    )
                })?;
            let probs = match rx.await {
                Ok(Ok(p)) => p,
                Ok(Err(JobError::Deadline)) => {
                    return Err(EngineError::new(
                        EngineErrorKind::Deadline,
                        "the deadline passed before an inference worker was free",
                    ));
                }
                Ok(Err(JobError::Failed(e))) => {
                    return Err(EngineError::new(
                        EngineErrorKind::Internal,
                        format!("inference failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Err(EngineError::new(
                        EngineErrorKind::Internal,
                        "an inference worker stopped",
                    ));
                }
            };
            if probs.len() != rows * CLASS_COUNT {
                return Err(EngineError::new(
                    EngineErrorKind::Internal,
                    "the model returned the wrong number of probabilities",
                ));
            }
            // Counted once inference succeeded: `scored` means scored.
            self.metrics.scored.inc_by(planned.len() as u64);
            if let Some(p) = cx.scratch_mut::<Progress>() {
                p.scored_windows += rows;
            }
            for p in &planned {
                let mut best: Option<FieldScore> = None;
                for (row, &(start, end)) in p.rows.clone().zip(&p.ranges) {
                    let (score, class) =
                        score_of(&probs[row * CLASS_COUNT..(row + 1) * CLASS_COUNT])?;
                    if best.is_none_or(|b| score > b.score) {
                        best = Some(FieldScore {
                            score,
                            class,
                            start,
                            end,
                        });
                    }
                }
                if let Some(b) = best {
                    if p.complete && self.use_cache {
                        self.cache.put(p.key, b);
                    }
                    scored.insert(p.field, b);
                }
            }
        }
        let mut results: Vec<(usize, FieldScore)> = Vec::new();
        for (i, o) in outcomes {
            match o {
                FieldOutcome::Scored(s) => results.push((i, s)),
                FieldOutcome::SameAs(j) => {
                    if let Some(s) = scored.get(&j) {
                        results.push((i, *s));
                    }
                }
            }
        }
        results.extend(scored);
        results.sort_by_key(|(i, _)| *i);
        Ok(self.decide(fields, &results, unscored, skipped))
    }

    async fn observe(&self, _tx: &Transaction, _outcome: &Outcome, cx: &mut EngineCx<'_>) {
        if let Some(p) = cx.scratch_mut::<Progress>()
            && p.scored_windows > 0
        {
            self.metrics.windows.observe(p.scored_windows as f64);
        }
    }

    fn health(&self) -> Health {
        let alive = self.pool.alive();
        if alive == 0 {
            Health::Failed {
                reason: Cow::Borrowed("every inference worker stopped"),
            }
        } else if alive < self.pool.workers() {
            Health::Degraded {
                reason: Cow::Borrowed("some inference workers stopped"),
            }
        } else {
            Health::Ready
        }
    }
}
