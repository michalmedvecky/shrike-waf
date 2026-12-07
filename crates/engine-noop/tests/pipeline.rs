//! Integration tests: the pipeline (`shrike_core::pipeline`) driven with the
//! `noop` engine (spec 14.1 W4). Covers the rules of spec 3.5 and 3.6 and
//! the failure cases of spec 11.2 that the pipeline owns: 4 (config change
//! under load, at the level of the immutable snapshot), 5 (invalid config
//! rejected), 6 (deadline) and 7 (panic).
//!
//! Exceptions that need fields (path, `exclude_field`) and `marker`
//! findings end to end wait for the normaliser (W3): until then the view is
//! empty. They are covered by unit tests in `shrike-core` and `engine-noop`.

use std::sync::{Arc, Once, RwLock};
use std::time::{Duration, Instant};

use engine_noop::NoopFactory;
use serde_json::{Value, json};
use shrike_core::pipeline::EngineEntry;
use shrike_core::pipeline::{
    Exception, ExceptionAction, ExceptionMatch, Policy, Site, Sites, Step,
};
use shrike_core::{
    Action, Artifact, ArtifactRef, ArtifactStore, BodyState, Bytes, Client, Counter, EngineDeps,
    EngineFactory, FailMode, FailureReason, Gauge, Histogram, HttpVersion, MetricsError,
    MetricsRegistry, Mode, Outcome, Phase, Request, StateStore, StoreError, Transaction,
    TransactionId,
};

struct Stub;

impl StateStore for Stub {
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

impl ArtifactStore for Stub {
    fn open(&self, r: &ArtifactRef) -> Result<Artifact, StoreError> {
        Err(StoreError::new(format!("artifact {r} not found")))
    }
}

impl Counter for Stub {
    fn inc_by(&self, _: u64) {}
}
impl Gauge for Stub {
    fn set(&self, _: f64) {}
}
impl Histogram for Stub {
    fn observe(&self, _: f64) {}
}

impl MetricsRegistry for Stub {
    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError> {
        Ok(Arc::new(Stub))
    }
    fn gauge(&self, _: &str, _: &str, _: &[(&str, &str)]) -> Result<Arc<dyn Gauge>, MetricsError> {
        Ok(Arc::new(Stub))
    }
    fn histogram(
        &self,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
        _: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError> {
        Ok(Arc::new(Stub))
    }
}

fn deps() -> EngineDeps {
    EngineDeps {
        state: Arc::new(Stub),
        artifacts: Arc::new(Stub),
        metrics: Arc::new(Stub),
        span: tracing::Span::none(),
    }
}

/// Keeps the expected panics of the `noop` engine out of the test output.
fn quiet_injected_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let injected = info
                .payload()
                .downcast_ref::<&str>()
                .is_some_and(|m| m.contains("injected panic"));
            if !injected {
                default(info);
            }
        }));
    });
}

fn noop(config: &str, mode: Mode, spec: Value) -> EngineEntry {
    let engine = NoopFactory
        .build(&spec, &deps())
        .expect("valid noop config");
    EngineEntry::new(config, NoopFactory.kind(), mode, engine)
}

fn site(entries: Vec<EngineEntry>) -> Site {
    Site::new("default", Arc::new(Policy::new(entries)))
}

fn tx(method: &'static [u8], has_body: bool) -> Transaction {
    let mut request = Request::new(
        Bytes::from_static(method),
        Bytes::from_static(b"/index.html?q=1"),
        HttpVersion::Http11,
    );
    request.has_body = has_body;
    Transaction::new(
        TransactionId::from_bytes([3; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        request,
    )
}

/// Runs the headers phase, and the body phase with a small body if asked.
async fn run(site: &Arc<Site>, tx: &mut Transaction) -> (Outcome, shrike_core::pipeline::Report) {
    let mut run = site.start(tx, Instant::now());
    let outcome = match run.request_headers(tx).await {
        Step::Done(o) => o,
        Step::NeedBody { .. } => {
            run.request_body(tx, Bytes::from_static(b"a=1"), BodyState::Complete)
                .await
        }
    };
    let (report, observer) = run.finish();
    assert!(observer.run(tx).await.is_empty());
    (outcome, report)
}

#[tokio::test]
async fn modes_and_order() {
    let s = Arc::new(site(vec![
        noop("off", Mode::Off, json!({"verdict": "block"})),
        noop("detect-block", Mode::Detect, json!({"verdict": "block"})),
        noop("detect-allow", Mode::Detect, json!({"verdict": "allow"})),
        noop("pass", Mode::Block, json!({})),
        noop("enforce", Mode::Block, json!({"verdict": "block"})),
        noop("never", Mode::Block, json!({"verdict": "allow"})),
    ]));
    let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
    assert_eq!(outcome.action, Action::Block);
    assert_eq!(outcome.status, Some(403));
    assert_eq!(outcome.config.as_deref(), Some("enforce"));
    assert!(report.would_block);
    let ran: Vec<&str> = report.records.iter().map(|r| &*r.config).collect();
    assert_eq!(ran, ["detect-block", "detect-allow", "pass", "enforce"]);
    let reasons: Vec<&str> = report
        .records
        .iter()
        .map(|r| r.decision.as_ref().unwrap().reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        ["noop.block", "noop.allow", "noop.pass", "noop.block"]
    );
    assert_eq!(report.foreign_reasons, 0);
}

#[tokio::test]
async fn enforced_allow_wins_and_default_is_allow() {
    let s = Arc::new(site(vec![
        noop("allow-list", Mode::Block, json!({"verdict": "allow"})),
        noop("blocker", Mode::Block, json!({"verdict": "block"})),
    ]));
    let (outcome, _) = run(&s, &mut tx(b"GET", false)).await;
    assert_eq!(outcome.action, Action::Allow);
    assert_eq!(outcome.config.as_deref(), Some("allow-list"));

    let s = Arc::new(site(vec![noop("pass", Mode::Block, json!({}))]));
    let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
    assert_eq!(outcome, Outcome::new(Action::Allow, None, None, None));
    assert!(!report.has_detection());
}

#[tokio::test]
async fn body_phase() {
    let s = Arc::new(site(vec![noop(
        "body",
        Mode::Block,
        json!({"verdict": "block", "phases": ["request_body"]}),
    )]));
    // No body: the engine is never called.
    let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
    assert_eq!(outcome.action, Action::Allow);
    assert!(report.records.is_empty());
    // With a body: requested, then blocked in request_body.
    let mut t = tx(b"POST", true);
    let mut r = s.start(&t, Instant::now());
    assert_eq!(
        r.request_headers(&t).await,
        Step::NeedBody { max_bytes: 131_072 }
    );
    let outcome = r
        .request_body(&mut t, Bytes::from_static(b"a=1"), BodyState::Truncated)
        .await;
    assert_eq!(outcome.action, Action::Block);
    assert_eq!(r.records()[0].phase, Phase::RequestBody);
    assert_eq!(t.body_state(), BodyState::Truncated);
}

/// Spec 11.2 case 6: an engine exceeds the deadline.
#[tokio::test]
async fn case_6_deadline_applies_the_fail_mode_at_the_deadline() {
    for (fail_mode, action, status) in [
        (FailMode::Open, Action::FailOpen, None),
        (FailMode::Closed, Action::FailClosed, Some(503)),
    ] {
        let s = Arc::new(
            site(vec![
                noop(
                    "slow",
                    Mode::Block,
                    json!({"verdict": "block", "delay_ms": 5000}),
                ),
                noop("after", Mode::Block, json!({"verdict": "block"})),
            ])
            .with_fail_mode(fail_mode)
            .with_deadline(Duration::from_millis(20)),
        );
        let start = Instant::now();
        let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(20), "{took:?}");
        assert!(
            took < Duration::from_millis(2000),
            "stopped waiting: {took:?}"
        );
        assert_eq!(
            outcome,
            Outcome::new(action, status, None, Some(FailureReason::Deadline))
        );
        assert_eq!(report.records.len(), 1, "nothing runs after the deadline");
        assert_eq!(report.records[0].failure, Some(FailureReason::Deadline));
    }
}

#[tokio::test]
async fn delay_within_the_deadline_is_fine() {
    let s = Arc::new(
        site(vec![noop(
            "jitter",
            Mode::Block,
            json!({"verdict": "block", "delay_ms": 1, "jitter_ms": 3}),
        )])
        .with_deadline(Duration::from_millis(500)),
    );
    for _ in 0..5 {
        let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
        assert_eq!(outcome.action, Action::Block);
        assert!(report.records[0].duration >= Duration::from_millis(1));
    }
}

/// Spec 11.2 case 7: an engine panics.
#[tokio::test]
async fn case_7_panic_gets_the_fail_mode_and_the_pipeline_survives() {
    quiet_injected_panics();
    let s = Arc::new(
        site(vec![
            noop("panics", Mode::Block, json!({"panic_rate": 1.0})),
            noop("after", Mode::Detect, json!({})),
        ])
        .with_fail_mode(FailMode::Closed),
    );
    for _ in 0..3 {
        let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
        assert_eq!(
            outcome,
            Outcome::new(
                Action::FailClosed,
                Some(503),
                None,
                Some(FailureReason::EngineError)
            )
        );
        assert_eq!(report.records[0].failure, Some(FailureReason::EngineError));
        assert!(report.records[1].decision.is_some(), "the chain went on");
    }
}

#[tokio::test]
async fn errors_and_failed_health() {
    for spec in [json!({"error_rate": 1.0}), json!({"health": "failed"})] {
        let s = Arc::new(site(vec![noop("broken", Mode::Detect, spec)]));
        let (outcome, report) = run(&s, &mut tx(b"GET", false)).await;
        assert_eq!(
            outcome,
            Outcome::new(
                Action::FailOpen,
                None,
                None,
                Some(FailureReason::EngineError)
            )
        );
        assert!(report.records[0].decision.is_none());
    }
    // A later engine in block mode still enforces its verdict.
    let s = Arc::new(site(vec![
        noop("broken", Mode::Block, json!({"error_rate": 1.0})),
        noop("blocker", Mode::Block, json!({"verdict": "block"})),
    ]));
    let (outcome, _) = run(&s, &mut tx(b"GET", false)).await;
    assert_eq!(outcome.action, Action::Block);
}

#[tokio::test]
async fn method_exception_skips_the_engine() {
    let ex = Exception::new(
        "options",
        vec![Arc::from("blocker")],
        ExceptionMatch {
            method: Some(Bytes::from_static(b"OPTIONS")),
            ..Default::default()
        },
        ExceptionAction::SkipEngine,
    )
    .unwrap();
    let s = Arc::new(
        site(vec![noop(
            "blocker",
            Mode::Block,
            json!({"verdict": "block"}),
        )])
        .with_exceptions(vec![ex]),
    );
    assert_eq!(
        run(&s, &mut tx(b"OPTIONS", false)).await.0.action,
        Action::Allow
    );
    assert_eq!(
        run(&s, &mut tx(b"GET", false)).await.0.action,
        Action::Block
    );
}

/// Spec 11.2 case 5 at the pipeline's level: an invalid config is rejected
/// by `build`, and the running site keeps serving.
#[tokio::test]
async fn case_5_invalid_config_is_rejected_and_the_running_site_serves() {
    let running = Arc::new(site(vec![noop(
        "e",
        Mode::Block,
        json!({"verdict": "block"}),
    )]));
    let err = NoopFactory
        .build(
            &json!({"verdict": "sometimes", "delay_ms": "slow"}),
            &deps(),
        )
        .err()
        .expect("invalid config rejected");
    assert_eq!(err.issues().len(), 2);
    let (outcome, _) = run(&running, &mut tx(b"GET", false)).await;
    assert_eq!(outcome.action, Action::Block);
}

/// Spec 11.2 case 4 at the pipeline's level: a run keeps the configuration
/// it started on, across the wait for the body, so every report carries
/// exactly the old or the new revision and only that revision's configs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn case_4_config_change_under_load() {
    // Both entries run in both phases; config names carry the revision.
    let make = |rev: u64| {
        let entry = |n: &str| {
            noop(
                &format!("v{rev}-{n}"),
                Mode::Detect,
                json!({"phases": ["request_headers", "request_body"], "jitter_ms": 1}),
            )
        };
        Arc::new(Sites::new(
            rev,
            [Arc::new(
                site(vec![entry("a"), entry("b")]).with_deadline(Duration::from_secs(5)),
            )],
        ))
    };
    let check = |report: &shrike_core::pipeline::Report| {
        let prefix = format!("v{}-", report.revision);
        assert_eq!(report.records.len(), 4, "both entries, both phases");
        for r in &report.records {
            assert!(
                r.config.starts_with(&prefix),
                "{} in a revision {} run",
                r.config,
                report.revision
            );
        }
    };
    let current = Arc::new(RwLock::new(make(1)));

    // Deterministic: the swap happens between NeedBody and the body.
    let mut waiting = Vec::new();
    for _ in 0..20 {
        let t = tx(b"POST", true);
        let sites = Arc::clone(&current.read().unwrap());
        let mut run = sites.start("any-site", &t, Instant::now()).unwrap();
        assert!(matches!(
            run.request_headers(&t).await,
            Step::NeedBody { .. }
        ));
        waiting.push((t, run));
    }
    *current.write().unwrap() = make(2);
    for (mut t, mut run) in waiting {
        run.request_body(&mut t, Bytes::from_static(b"a=1"), BodyState::Complete)
            .await;
        let (report, _) = run.finish();
        assert_eq!(report.revision, 1);
        check(&report);
    }

    // Under load: tasks resolve from the shared holder themselves, wait a
    // little for the "body", while the holder is swapped several times.
    let tasks: Vec<_> = (0..400)
        .map(|i| {
            let current = Arc::clone(&current);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(i * 25)).await;
                let sites = Arc::clone(&current.read().unwrap());
                let mut t = tx(b"POST", true);
                let mut run = sites.start("any-site", &t, Instant::now()).unwrap();
                drop(sites);
                assert!(matches!(
                    run.request_headers(&t).await,
                    Step::NeedBody { .. }
                ));
                tokio::time::sleep(Duration::from_millis(2)).await;
                run.request_body(&mut t, Bytes::from_static(b"a=1"), BodyState::Complete)
                    .await;
                run.finish().0
            })
        })
        .collect();
    for rev in 3..=6 {
        tokio::time::sleep(Duration::from_millis(2)).await;
        *current.write().unwrap() = make(rev);
    }
    let mut seen = std::collections::BTreeSet::new();
    for t in tasks {
        let report = t.await.unwrap();
        check(&report);
        seen.insert(report.revision);
    }
    assert!(seen.len() >= 2, "the load spanned a swap: {seen:?}");
}

/// Failures under load: many transactions in parallel with injected errors
/// and panics; every one gets an outcome and nothing escapes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_under_load() {
    quiet_injected_panics();
    let s = Arc::new(site(vec![
        noop(
            "flaky",
            Mode::Block,
            json!({"error_rate": 0.3, "panic_rate": 0.1, "jitter_ms": 1, "seed": 7}),
        ),
        noop("blocker", Mode::Detect, json!({"verdict": "block"})),
    ]));
    let tasks: Vec<_> = (0..500)
        .map(|_| {
            let s = Arc::clone(&s);
            tokio::spawn(async move { run(&s, &mut tx(b"GET", false)).await })
        })
        .collect();
    let (mut ok, mut failed) = (0, 0);
    for t in tasks {
        let (outcome, report) = t.await.expect("no panic escapes the pipeline");
        assert!(report.would_block);
        match outcome.action {
            Action::Allow => ok += 1,
            Action::FailOpen => {
                assert_eq!(outcome.failure, Some(FailureReason::EngineError));
                failed += 1;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(ok + failed, 500);
    assert!(failed > 100 && ok > 200, "ok {ok}, failed {failed}");
}
