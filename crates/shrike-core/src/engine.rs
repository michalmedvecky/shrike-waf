//! The engine interface (spec 4): the traits an engine implements and what
//! the pipeline hands to it.

use std::any::Any;
use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;

use crate::decision::Decision;
use crate::normalised::{Field, FieldRef};
use crate::phase::{Phase, PhaseSet};
use crate::policy::{Action, FailureReason};
use crate::store::{ArtifactStore, MetricsRegistry, StateStore};
use crate::transaction::Transaction;

/// Builds engine instances of one kind. Registered once per engine kind at
/// daemon start (spec 4).
pub trait EngineFactory: Send + Sync {
    /// Stable kind name: `ml`, `modsec`, `ipfilter`, `noop`. It matches
    /// `^[a-z][a-z0-9_]{0,61}$` (see [`is_valid_engine_kind`]; the daemon
    /// rejects any other kind at registration), so that a reason
    /// `<kind>.<code>` fits in 64 bytes. It is the `<engine>` part of every
    /// [`Reason`](crate::Reason) the engine returns and of its metric names.
    fn kind(&self) -> &'static str;

    /// The engine implementation's version, listed by `GET /v1/engines`
    /// (spec 7.2). Normally `env!("CARGO_PKG_VERSION")` of the engine crate.
    fn version(&self) -> &'static str;

    /// JSON Schema of this engine's config `spec`. Served by the API.
    fn config_schema(&self) -> serde_json::Value;

    /// Validates a config `spec` and builds an immutable engine instance from
    /// it.
    ///
    /// MUST fail on any invalid config, including a missing or corrupt
    /// artifact (spec 4.1 rule 2). A failed build leaves the running instance
    /// untouched.
    ///
    /// The daemon calls `build` off the request path, on a thread where
    /// blocking is allowed: it may read artifacts and state, run golden
    /// vectors and register metrics. A build is not necessarily activated
    /// (dry runs, rejected change sets); see [`MetricsRegistry`] for what that
    /// means for metrics. An instance is rebuilt only when its own
    /// `EngineConfig` changes.
    fn build(
        &self,
        spec: &serde_json::Value,
        deps: &EngineDeps,
    ) -> Result<Arc<dyn Engine>, ConfigError>;
}

/// Whether `kind` is a valid engine kind: `^[a-z][a-z0-9_]{0,61}$`.
///
/// The daemon calls it when it registers an [`EngineFactory`] and refuses to
/// start on an invalid kind. The 62-byte limit leaves room for a dot and at
/// least one code character within the 64-byte [`Reason`](crate::Reason).
pub const fn is_valid_engine_kind(kind: &str) -> bool {
    let b = kind.as_bytes();
    if b.is_empty() || b.len() > 62 || !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// One immutable engine instance, built from one engine config (spec 4).
///
/// A config change builds a new instance and the pipeline swaps the pointer;
/// transactions in flight finish on the old one (spec 4.1 rule 1).
#[async_trait]
pub trait Engine: Send + Sync {
    /// Phases this instance wants to be called in. [`Phase::Log`] means
    /// [`observe`](Self::observe) calls; any other phase means
    /// [`inspect`](Self::inspect) calls. The reserved response phases may be
    /// declared (the API lists all five phases) but are never called in the
    /// MVP.
    fn phases(&self) -> PhaseSet;

    /// Inspects one phase of one transaction.
    ///
    /// MUST respect [`EngineCx::deadline`] and MUST NOT make blocking calls;
    /// CPU work up to the deadline is allowed, and engines that batch await
    /// a channel (spec 4.1 rule 6). Fields in [`EngineCx::excluded`] MUST be
    /// skipped.
    ///
    /// **Deadline and cancellation.** When the deadline passes, the pipeline
    /// drops the returned future and applies the fail mode with reason
    /// `deadline`. Engines MUST be cancel-safe: no shared state may be left
    /// broken if the future is dropped at any `.await`. Work already handed to
    /// a worker pool may finish and its result is discarded; a pool worker
    /// should check the deadline before it starts a job. An engine that sees
    /// the deadline pass itself may return [`EngineErrorKind::Deadline`].
    ///
    /// **Runtime.** The daemon runs `inspect` on a multi-threaded tokio
    /// runtime, but `inspect` uses only runtime-agnostic async code: no
    /// tokio timers, spawning or I/O. The one exception is channels to the
    /// engine's own worker pool; tokio's `sync` channels are fine.
    async fn inspect(
        &self,
        phase: Phase,
        tx: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError>;

    /// Called after the verdict was sent, if [`Phase::Log`] is in
    /// [`phases`](Self::phases), with the final outcome and the same
    /// [`EngineCx`] that the `inspect` calls of this transaction used, so the
    /// engine finds its scratch state and the excluded fields there.
    ///
    /// It runs off the request path, on a runtime or thread pool separate
    /// from the one serving connectors and the API, where blocking calls
    /// (such as [`StateStore`] calls) are allowed. It is called for every
    /// engine entry of the policy that is not in mode `off` and declared
    /// `log` (an engine in mode `off` is never called), except one skipped
    /// by a `skip_engine` exception; it is also called when `inspect` failed or was never
    /// called because an earlier engine ended the pipeline (scratch is then
    /// whatever `inspect` left, possibly nothing). The deadline in `cx` has
    /// no meaning here.
    ///
    /// The default does nothing.
    async fn observe(&self, tx: &Transaction, outcome: &Outcome, cx: &mut EngineCx<'_>) {
        let _ = (tx, outcome, cx);
    }

    /// Liveness and readiness of this instance. Called often; must be cheap.
    fn health(&self) -> Health;
}

/// What the daemon provides to [`EngineFactory::build`] (spec 4.1 rule 4).
///
/// Every service is scoped to the engine config being built. An instance may
/// keep clones of what it needs for as long as it lives.
#[derive(Clone)]
pub struct EngineDeps {
    /// State that outlives the instance, keyed within this engine config.
    /// Used in `build` and `observe` only, never in `inspect`.
    pub state: Arc<dyn StateStore>,
    /// Read-only, digest-verified artifacts (models, rulesets).
    pub artifacts: Arc<dyn ArtifactStore>,
    /// The engine's own metrics.
    pub metrics: Arc<dyn MetricsRegistry>,
    /// The logger: a `tracing` span that carries the `engine` and `config`
    /// fields. Engines log inside it (`span.in_scope(..)` or
    /// `tracing::info!(parent: &span, ..)`) and never log request payloads
    /// below level `trace` (spec 6.9).
    pub span: tracing::Span,
}

impl fmt::Debug for EngineDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineDeps")
            .field("span", &self.span)
            .finish_non_exhaustive()
    }
}

/// What the pipeline hands to one engine for one transaction (spec 4.1
/// rule 5).
///
/// The pipeline creates one per engine and transaction, passes the same one
/// to every [`Engine::inspect`] call for that transaction and keeps it until
/// [`Engine::observe`], so scratch state set in `request_headers` is there in
/// `request_body` and in `observe`.
pub struct EngineCx<'a> {
    deadline: Instant,
    excluded: &'a [FieldRef],
    scratch: Option<Box<dyn Any + Send>>,
}

impl<'a> EngineCx<'a> {
    /// A context with the transaction's deadline and the fields that
    /// exceptions hide from this engine (spec 6.4, `exclude_field`).
    pub fn new(deadline: Instant, excluded: &'a [FieldRef]) -> Self {
        EngineCx {
            deadline,
            excluded,
            scratch: None,
        }
    }

    /// The point in time by which the engine must have answered.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The time left until the deadline; zero once it has passed.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// The fields this engine must not inspect.
    pub fn excluded(&self) -> &'a [FieldRef] {
        self.excluded
    }

    /// Whether `field` is excluded for this engine.
    pub fn is_excluded(&self, field: &Field) -> bool {
        self.excluded.iter().any(|r| r.matches(field))
    }

    /// The scratch state, if it was set with type `T`.
    pub fn scratch<T: Any + Send>(&self) -> Option<&T> {
        self.scratch.as_deref()?.downcast_ref()
    }

    /// The scratch state, mutably, if it was set with type `T`.
    pub fn scratch_mut<T: Any + Send>(&mut self) -> Option<&mut T> {
        self.scratch.as_deref_mut()?.downcast_mut()
    }

    /// Sets the scratch state, replacing any previous value. It lives until
    /// `observe` returns (or the last phase, for engines without `log`) and
    /// is dropped with the context.
    pub fn set_scratch<T: Any + Send>(&mut self, value: T) {
        self.scratch = Some(Box::new(value));
    }

    /// A context that carries over the scratch state of an earlier phase.
    /// The pipeline keeps the scratch between phases, because the context
    /// itself borrows the excluded fields and cannot outlive one call.
    #[cfg(feature = "pipeline")]
    pub(crate) fn with_scratch(
        deadline: Instant,
        excluded: &'a [FieldRef],
        scratch: Option<Box<dyn Any + Send>>,
    ) -> Self {
        EngineCx {
            deadline,
            excluded,
            scratch,
        }
    }

    /// The scratch state, for the next phase or `observe`.
    #[cfg(feature = "pipeline")]
    pub(crate) fn into_scratch(self) -> Option<Box<dyn Any + Send>> {
        self.scratch
    }
}

impl fmt::Debug for EngineCx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineCx")
            .field("deadline", &self.deadline)
            .field("excluded", &self.excluded)
            .field("scratch", &self.scratch.is_some())
            .finish()
    }
}

/// The final outcome of a transaction, passed to [`Engine::observe`].
///
/// Non-exhaustive, so that later milestones can add fields (such as the
/// response status for learning, spec 15.1): build one with
/// [`Outcome::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// What happened to the request.
    pub action: Action,
    /// The HTTP status sent when the request was blocked (`block` or
    /// `fail_closed`); `None` when it was let through.
    pub status: Option<u16>,
    /// The engine config whose enforced verdict ended the pipeline, if any.
    pub config: Option<Arc<str>>,
    /// Why the fail mode applied, when the action is `fail_open` or
    /// `fail_closed`.
    pub failure: Option<FailureReason>,
}

impl Outcome {
    /// An outcome with every field given. Fields added later get a neutral
    /// default here.
    pub fn new(
        action: Action,
        status: Option<u16>,
        config: Option<Arc<str>>,
        failure: Option<FailureReason>,
    ) -> Self {
        Outcome {
            action,
            status,
            config,
            failure,
        }
    }
}

/// The health of an engine instance (spec 4.1 rule 8).
///
/// Serialized as `{"state":"ready"}`, `{"state":"degraded","reason":"…"}`
/// or `{"state":"failed","reason":"…"}`: `reason` is present only when
/// degraded or failed. `GET /v1/status` shows this per instance, together
/// with the config name and engine kind the daemon adds.
///
/// Non-exhaustive: states may be added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Health {
    /// Working normally.
    Ready,
    /// Working with reduced capability.
    Degraded {
        /// Why, in one sentence.
        reason: Cow<'static, str>,
    },
    /// Not working. The pipeline skips the engine and treats it as an engine
    /// error under the site's fail mode.
    Failed {
        /// Why, in one sentence.
        reason: Cow<'static, str>,
    },
}

/// The kind of an [`EngineError`].
///
/// Non-exhaustive: kinds may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EngineErrorKind {
    /// The engine noticed that the deadline passed and stopped.
    Deadline,
    /// The engine is shedding load, such as a full inference worker pool
    /// (spec 9.2).
    Overloaded,
    /// Anything else that went wrong inside the engine.
    Internal,
}

/// An error from [`Engine::inspect`]. The pipeline applies the site's fail
/// mode with the reason [`EngineError::failure_reason`] gives (spec 3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    kind: EngineErrorKind,
    message: Cow<'static, str>,
}

impl EngineError {
    /// An error of `kind`. The message follows `dev-docs/conventions.md` and
    /// never contains request data.
    pub fn new(kind: EngineErrorKind, message: impl Into<Cow<'static, str>>) -> Self {
        EngineError {
            kind,
            message: message.into(),
        }
    }

    /// The kind.
    pub fn kind(&self) -> EngineErrorKind {
        self.kind
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The failure reason the pipeline records: `deadline`, `overloaded`, or
    /// `engine_error` for internal errors.
    pub fn failure_reason(&self) -> FailureReason {
        match self.kind {
            EngineErrorKind::Deadline => FailureReason::Deadline,
            EngineErrorKind::Overloaded => FailureReason::Overloaded,
            EngineErrorKind::Internal => FailureReason::EngineError,
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

/// One problem in an engine config.
///
/// Serialized as `{"path":"/model","message":"…"}`; the local API returns
/// these in its 422 problem details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigIssue {
    /// JSON Pointer (RFC 6901) to the failing value, relative to the
    /// config's `spec`: `""` for the whole spec, `/thresholds/block` for a
    /// nested key. The daemon prefixes it with the resource's own path.
    pub path: String,
    /// What is wrong and, when obvious, how to fix it
    /// (`dev-docs/conventions.md`).
    pub message: String,
}

/// Why [`EngineFactory::build`] refused a config: one or more issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    issues: Vec<ConfigIssue>,
}

impl ConfigError {
    /// An error with these issues. An empty list is turned into one issue
    /// at the root, so that an error always says something.
    pub fn new(issues: Vec<ConfigIssue>) -> Self {
        if issues.is_empty() {
            return ConfigError::single("", "invalid config");
        }
        ConfigError { issues }
    }

    /// An error with one issue at `path`.
    pub fn single(path: impl Into<String>, message: impl Into<String>) -> Self {
        ConfigError {
            issues: vec![ConfigIssue {
                path: path.into(),
                message: message.into(),
            }],
        }
    }

    /// The issues; never empty.
    pub fn issues(&self) -> &[ConfigIssue] {
        &self.issues
    }
}

impl fmt::Display for ConfigError {
    /// Formats as `spec/model: message; spec: message`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, issue) in self.issues.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "spec{}: {}", issue.path, issue.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;

    use super::*;
    use crate::decision::{Finding, Reason, Score, Verdict};
    use crate::normalised::LocationKind;
    use crate::store::{
        Artifact, ArtifactRef, Counter, Gauge, Histogram, MetricsError, StoreError,
    };
    use crate::transaction::tests::sample;

    /// Polls a future that completes without waiting, as every fake here does.
    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("fake future was pending"),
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

    struct NoArtifacts;
    impl ArtifactStore for NoArtifacts {
        fn open(&self, r: &ArtifactRef) -> Result<Artifact, StoreError> {
            Err(StoreError::new(format!("artifact {r} not found")))
        }
    }

    struct Nop;
    impl Counter for Nop {
        fn inc_by(&self, _: u64) {}
    }
    impl Gauge for Nop {
        fn set(&self, _: f64) {}
    }
    impl Histogram for Nop {
        fn observe(&self, _: f64) {}
    }

    struct NopMetrics;
    impl MetricsRegistry for NopMetrics {
        fn counter(
            &self,
            _: &str,
            _: &str,
            _: &[(&str, &str)],
        ) -> Result<Arc<dyn Counter>, MetricsError> {
            Ok(Arc::new(Nop))
        }
        fn gauge(
            &self,
            _: &str,
            _: &str,
            _: &[(&str, &str)],
        ) -> Result<Arc<dyn Gauge>, MetricsError> {
            Ok(Arc::new(Nop))
        }
        fn histogram(
            &self,
            name: &str,
            _: &str,
            _: &[(&str, &str)],
            _: &[f64],
        ) -> Result<Arc<dyn Histogram>, MetricsError> {
            Err(MetricsError::new(format!("metric {name} rejected")))
        }
    }

    fn deps() -> EngineDeps {
        EngineDeps {
            state: Arc::new(NoState),
            artifacts: Arc::new(NoArtifacts),
            metrics: Arc::new(NopMetrics),
            span: tracing::Span::none(),
        }
    }

    /// A fake engine: blocks when the query parameter it watches is present
    /// and not excluded, counts its calls in scratch, records observed
    /// outcomes.
    struct Fake {
        calls: Arc<dyn Counter>,
        observed: Mutex<Vec<(Outcome, Option<u32>)>>,
    }

    const FAKE_REASON: Reason = Reason::from_static("fake.watch");

    #[async_trait]
    impl Engine for Fake {
        fn phases(&self) -> PhaseSet {
            PhaseSet::single(Phase::RequestHeaders)
                .with(Phase::RequestBody)
                .with(Phase::Log)
        }

        async fn inspect(
            &self,
            phase: Phase,
            tx: &Transaction,
            cx: &mut EngineCx<'_>,
        ) -> Result<Decision, EngineError> {
            self.calls.inc();
            if cx.remaining().is_zero() {
                return Err(EngineError::new(
                    EngineErrorKind::Deadline,
                    "deadline passed",
                ));
            }
            match cx.scratch_mut::<u32>() {
                Some(n) => *n += 1,
                None => cx.set_scratch(1u32),
            }
            let watched = Field {
                kind: LocationKind::Query,
                name: Bytes::from_static(b"q"),
                raw: Bytes::new(),
                decoded: Bytes::new(),
            };
            let present = tx
                .parsed()
                .fields()
                .iter()
                .any(|f| watched.field_ref().matches(f));
            let hit = present && !cx.is_excluded(&watched);
            let mut d = if hit && phase == Phase::RequestBody {
                Decision::new(
                    Verdict::Block,
                    Score::ONE,
                    FAKE_REASON,
                    "watched field present",
                )
            } else {
                Decision::new(Verdict::Pass, Score::ZERO, FAKE_REASON, "nothing to report")
            };
            if hit {
                d.findings.push(
                    Finding::new(watched.field_ref(), "other_attack", d.score, 0..0).unwrap(),
                );
            }
            Ok(d)
        }

        async fn observe(&self, _tx: &Transaction, outcome: &Outcome, cx: &mut EngineCx<'_>) {
            let calls = cx.scratch::<u32>().copied();
            self.observed.lock().unwrap().push((outcome.clone(), calls));
        }

        fn health(&self) -> Health {
            Health::Degraded {
                reason: Cow::Borrowed("running without a model"),
            }
        }
    }

    struct FakeFactory;

    impl EngineFactory for FakeFactory {
        fn kind(&self) -> &'static str {
            "fake"
        }
        fn version(&self) -> &'static str {
            "1.0.0"
        }
        fn config_schema(&self) -> serde_json::Value {
            serde_json::json!({"type": "object"})
        }
        fn build(
            &self,
            spec: &serde_json::Value,
            deps: &EngineDeps,
        ) -> Result<Arc<dyn Engine>, ConfigError> {
            if let Some(model) = spec.get("model") {
                let r: ArtifactRef = serde_json::from_value(model.clone())
                    .map_err(|e| ConfigError::single("/model", e.to_string()))?;
                deps.artifacts
                    .open(&r)
                    .map_err(|e| ConfigError::single("/model", e.to_string()))?;
            }
            if spec.get("histogram").is_some() {
                deps.metrics
                    .histogram("shrike_fake_x_seconds", "x", &[], &[0.1])
                    .map_err(|e| ConfigError::single("/histogram", e.to_string()))?;
            }
            deps.state
                .put(b"k", b"v")
                .map_err(|e| ConfigError::single("", e.to_string()))?;
            assert_eq!(deps.state.get(b"k").unwrap(), None);
            deps.state.delete(b"k").unwrap();
            deps.metrics
                .gauge("shrike_fake_up", "up", &[])
                .unwrap()
                .set(1.0);
            let calls = deps
                .metrics
                .counter("shrike_fake_calls_total", "calls", &[("phase", "any")])
                .map_err(|e| ConfigError::single("", e.to_string()))?;
            Ok(Arc::new(Fake {
                calls,
                observed: Mutex::new(Vec::new()),
            }))
        }
    }

    #[test]
    fn engine_is_usable_as_a_trait_object() {
        let factory: Arc<dyn EngineFactory> = Arc::new(FakeFactory);
        assert_eq!(factory.kind(), "fake");
        assert_eq!(factory.version(), "1.0.0");
        assert_eq!(factory.config_schema()["type"], "object");
        let engine: Arc<dyn Engine> = factory.build(&serde_json::json!({}), &deps()).unwrap();
        assert!(engine.phases().contains(Phase::Log));
        assert!(matches!(engine.health(), Health::Degraded { .. }));

        let mut tx = sample();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut cx = EngineCx::new(deadline, &[]);
        let d = block_on(engine.inspect(Phase::RequestHeaders, &tx, &mut cx)).unwrap();
        assert_eq!(d.verdict, Verdict::Pass);
        assert_eq!(d.findings.len(), 1);

        tx.set_body(Bytes::from_static(b"q=1"), crate::BodyState::Complete);
        let d = block_on(engine.inspect(Phase::RequestBody, &tx, &mut cx)).unwrap();
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(
            cx.scratch::<u32>(),
            Some(&2),
            "scratch persists between phases"
        );
        assert_eq!(cx.scratch::<String>(), None, "wrong type reads as none");

        let outcome = Outcome::new(
            Action::Block,
            Some(403),
            Some(Arc::from("fake-default")),
            None,
        );
        let fake = Fake {
            calls: Arc::new(Nop),
            observed: Mutex::new(Vec::new()),
        };
        block_on(fake.observe(&tx, &outcome, &mut cx));
        assert_eq!(
            fake.observed.lock().unwrap()[0],
            (outcome.clone(), Some(2)),
            "observe sees the scratch state of inspect"
        );
        block_on(engine.observe(&tx, &outcome, &mut cx));
    }

    #[test]
    fn excluded_fields_are_hidden() {
        let engine = FakeFactory.build(&serde_json::json!({}), &deps()).unwrap();
        let mut tx = sample();
        tx.set_body(Bytes::new(), crate::BodyState::Complete);
        let excluded = [FieldRef::new(LocationKind::Query, "q").unwrap()];
        let mut cx = EngineCx::new(Instant::now() + Duration::from_secs(60), &excluded);
        assert_eq!(cx.excluded(), excluded);
        let d = block_on(engine.inspect(Phase::RequestBody, &tx, &mut cx)).unwrap();
        assert_eq!(d.verdict, Verdict::Pass);
        assert!(d.findings.is_empty());
        assert!(format!("{cx:?}").contains("scratch: true"));
    }

    #[test]
    fn passed_deadline_is_an_error() {
        let engine = FakeFactory.build(&serde_json::json!({}), &deps()).unwrap();
        let tx = sample();
        let mut cx = EngineCx::new(Instant::now(), &[]);
        assert_eq!(cx.remaining(), Duration::ZERO);
        assert!(cx.deadline() <= Instant::now());
        let err = block_on(engine.inspect(Phase::RequestHeaders, &tx, &mut cx)).unwrap_err();
        assert_eq!(err.kind(), EngineErrorKind::Deadline);
        assert_eq!(err.failure_reason(), FailureReason::Deadline);
    }

    #[test]
    fn default_observe_does_nothing() {
        struct Minimal;
        #[async_trait]
        impl Engine for Minimal {
            fn phases(&self) -> PhaseSet {
                PhaseSet::EMPTY
            }
            async fn inspect(
                &self,
                _: Phase,
                _: &Transaction,
                _: &mut EngineCx<'_>,
            ) -> Result<Decision, EngineError> {
                Err(EngineError::new(
                    EngineErrorKind::Internal,
                    "not implemented",
                ))
            }
            fn health(&self) -> Health {
                Health::Ready
            }
        }
        let engine: Arc<dyn Engine> = Arc::new(Minimal);
        let tx = sample();
        let outcome = Outcome::new(
            Action::FailOpen,
            None,
            None,
            Some(FailureReason::EngineError),
        );
        let mut cx = EngineCx::new(Instant::now(), &[]);
        block_on(engine.observe(&tx, &outcome, &mut cx));
        let err = block_on(engine.inspect(Phase::RequestHeaders, &tx, &mut cx)).unwrap_err();
        assert_eq!(err.failure_reason(), FailureReason::EngineError);
        assert!(engine.phases().is_empty());
        assert_eq!(engine.health(), Health::Ready);
    }

    #[test]
    fn build_failures_name_the_path() {
        let err = FakeFactory
            .build(&serde_json::json!({"model": "builtin:general"}), &deps())
            .err()
            .unwrap();
        assert_eq!(err.issues()[0].path, "/model");
        assert_eq!(
            err.to_string(),
            "spec/model: artifact builtin:general not found"
        );

        let err = FakeFactory
            .build(&serde_json::json!({"model": "general"}), &deps())
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .starts_with("spec/model: invalid artifact reference")
        );

        let err = FakeFactory
            .build(&serde_json::json!({"histogram": true}), &deps())
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "spec/histogram: metric shrike_fake_x_seconds rejected"
        );
    }

    #[test]
    fn config_error_shapes() {
        let e = ConfigError::new(vec![
            ConfigIssue {
                path: "/sensitivity".into(),
                message: "unknown value extreme (use low, medium or high)".into(),
            },
            ConfigIssue {
                path: String::new(),
                message: "unknown key foo".into(),
            },
        ]);
        assert_eq!(e.issues().len(), 2);
        assert_eq!(
            e.to_string(),
            "spec/sensitivity: unknown value extreme (use low, medium or high); spec: unknown key foo"
        );
        assert_eq!(
            serde_json::to_string(&e.issues()[0]).unwrap(),
            r#"{"path":"/sensitivity","message":"unknown value extreme (use low, medium or high)"}"#
        );
        let empty = ConfigError::new(Vec::new());
        assert_eq!(empty.issues().len(), 1);
        assert_eq!(empty.to_string(), "spec: invalid config");
    }

    #[test]
    fn engine_error_kinds_map_to_failure_reasons() {
        let e = EngineError::new(EngineErrorKind::Overloaded, "inference pool full");
        assert_eq!(e.kind(), EngineErrorKind::Overloaded);
        assert_eq!(e.failure_reason(), FailureReason::Overloaded);
        assert_eq!(e.message(), "inference pool full");
        assert_eq!(e.to_string(), "inference pool full");
    }

    #[test]
    fn engine_kinds_are_validated() {
        for ok in ["ml", "modsec", "ip_filter", "noop", "a", "x9"] {
            assert!(is_valid_engine_kind(ok), "{ok}");
        }
        let max = "a".repeat(62);
        assert!(is_valid_engine_kind(&max));
        let too_long = "a".repeat(63);
        for bad in [
            "",
            "ML",
            "9ml",
            "_ml",
            "ml-x",
            "ml.x",
            "mé",
            too_long.as_str(),
        ] {
            assert!(!is_valid_engine_kind(bad), "{bad}");
        }
        assert!(is_valid_engine_kind(FakeFactory.kind()));
    }

    #[test]
    fn health_json_shape() {
        assert_eq!(
            serde_json::to_string(&Health::Ready).unwrap(),
            r#"{"state":"ready"}"#
        );
        let failed = Health::Failed {
            reason: Cow::Borrowed("model file unreadable"),
        };
        let json = serde_json::to_string(&failed).unwrap();
        assert_eq!(
            json,
            r#"{"state":"failed","reason":"model file unreadable"}"#
        );
    }

    #[test]
    fn deps_debug_hides_services() {
        let s = format!("{:?}", deps());
        assert!(s.starts_with("EngineDeps"), "{s}");
    }
}
