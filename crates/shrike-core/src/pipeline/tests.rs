//! Unit tests of the pipeline with fixture engines. The integration tests
//! with `engine-noop` live in `crates/engine-noop/tests/`.

use std::borrow::Cow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use super::*;
use crate::decision::{Reason, Score};
use crate::normalised::{Field, LocationKind, NormalisedView};
use crate::transaction::{Client, Header, HttpVersion, Request, TransactionId};

#[derive(Clone, Copy)]
enum Behave {
    Verdict(Verdict),
    Error(EngineErrorKind),
    PanicAsync,
    Hang,
    /// Blocks the thread (CPU work that never yields), then answers.
    Busy(Duration, Verdict),
    /// Pends forever holding a local that panics when dropped.
    HangPanicOnDrop,
}

struct PanicOnDrop;

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        panic!("fixture drop panic");
    }
}

struct Fx {
    phases: PhaseSet,
    behave: Behave,
    health: Health,
    reason: Reason,
    calls: AtomicUsize,
    /// Per call: phase, excluded field count, scratch value seen.
    seen: Mutex<Vec<(Phase, usize, Option<u32>)>>,
    observed: Mutex<Vec<(Action, Option<u32>)>>,
    panic_in_observe: bool,
}

impl Fx {
    fn new(behave: Behave) -> Self {
        Fx {
            phases: PhaseSet::single(Phase::RequestHeaders),
            behave,
            health: Health::Ready,
            reason: Reason::from_static("fx.test"),
            calls: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            observed: Mutex::new(Vec::new()),
            panic_in_observe: false,
        }
    }
    fn phases(mut self, phases: PhaseSet) -> Self {
        self.phases = phases;
        self
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

const ALL_PHASES: PhaseSet = PhaseSet::single(Phase::RequestHeaders)
    .with(Phase::RequestBody)
    .with(Phase::Log);

#[async_trait]
impl Engine for Fx {
    fn phases(&self) -> PhaseSet {
        self.phases
    }

    async fn inspect(
        &self,
        phase: Phase,
        _tx: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let seen = cx.scratch::<u32>().copied();
        cx.set_scratch(seen.unwrap_or(0) + 1);
        self.seen
            .lock()
            .unwrap()
            .push((phase, cx.excluded().len(), seen));
        match self.behave {
            Behave::Verdict(v) => Ok(Decision::new(v, Score::ONE, self.reason.clone(), "fixture")),
            Behave::Error(kind) => Err(EngineError::new(kind, "fixture error")),
            Behave::PanicAsync => panic!("fixture panic"),
            Behave::Hang => std::future::pending().await,
            Behave::Busy(d, v) => {
                std::thread::sleep(d);
                Ok(Decision::new(v, Score::ONE, self.reason.clone(), "fixture"))
            }
            Behave::HangPanicOnDrop => {
                let _guard = PanicOnDrop;
                std::future::pending().await
            }
        }
    }

    async fn observe(&self, _tx: &Transaction, outcome: &Outcome, cx: &mut EngineCx<'_>) {
        if self.panic_in_observe {
            panic!("fixture observe panic");
        }
        self.observed
            .lock()
            .unwrap()
            .push((outcome.action, cx.scratch::<u32>().copied()));
    }

    fn health(&self) -> Health {
        self.health.clone()
    }
}

/// An engine whose `inspect` panics before it returns a future, which an
/// `async_trait` engine cannot do.
struct SyncPanic;

impl Engine for SyncPanic {
    fn phases(&self) -> PhaseSet {
        PhaseSet::single(Phase::RequestHeaders)
    }
    fn inspect<'a, 'b, 'c, 'd, 'e>(
        &'a self,
        _phase: Phase,
        _tx: &'b Transaction,
        _cx: &'c mut EngineCx<'d>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Decision, EngineError>> + Send + 'e>,
    >
    where
        'a: 'e,
        'b: 'e,
        'c: 'e,
        'd: 'e,
    {
        panic!("panics while building the future")
    }
    fn health(&self) -> Health {
        Health::Ready
    }
}

struct PanicHealth;

#[async_trait]
impl Engine for PanicHealth {
    fn phases(&self) -> PhaseSet {
        PhaseSet::single(Phase::RequestHeaders)
    }
    async fn inspect(
        &self,
        _: Phase,
        _: &Transaction,
        _: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        unreachable!("never called when health panics")
    }
    fn health(&self) -> Health {
        panic!("health panics")
    }
}

fn entry(config: &str, mode: Mode, engine: Arc<dyn Engine>) -> EngineEntry {
    EngineEntry::new(config, "fx", mode, engine)
}

fn site(entries: Vec<EngineEntry>) -> Site {
    Site::new("default", Arc::new(Policy::new(entries)))
}

fn tx_with(method: &'static [u8], has_body: bool) -> Transaction {
    let mut request = Request::new(
        Bytes::from_static(method),
        Bytes::from_static(b"/"),
        HttpVersion::Http11,
    );
    request.has_body = has_body;
    request.headers.push(Header {
        name: Bytes::from_static(b"User-Agent"),
        value: Bytes::from_static(b"test"),
    });
    Transaction::new(
        TransactionId::from_bytes([7; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        request,
    )
}

fn tx() -> Transaction {
    tx_with(b"GET", false)
}

fn field(kind: LocationKind, name: &'static str, value: &'static str) -> Field {
    Field {
        kind,
        name: Bytes::from_static(name.as_bytes()),
        raw: Bytes::from_static(value.as_bytes()),
        decoded: Bytes::from_static(value.as_bytes()),
    }
}

/// A transaction whose view has the path `path` and one query field `q`.
fn tx_at(method: &'static [u8], path: &'static str) -> Transaction {
    let mut tx = tx_with(method, false);
    tx.set_parsed(NormalisedView::new(
        vec![
            field(LocationKind::Path, "", path),
            field(LocationKind::Query, "q", "1"),
        ],
        false,
    ));
    tx
}

async fn run(site: Site, tx: &Transaction) -> (Report, Observer) {
    let site = Arc::new(site);
    let mut run = site.start(tx, Instant::now());
    let step = run.request_headers(tx).await;
    assert!(matches!(step, Step::Done(_)), "{step:?}");
    run.finish()
}

fn actions(r: &Report) -> (Action, Option<u16>, Option<&str>, Option<FailureReason>) {
    (
        r.outcome.action,
        r.outcome.status,
        r.outcome.config.as_deref(),
        r.outcome.failure,
    )
}

#[tokio::test]
async fn no_engines_allows() {
    let (r, obs) = run(site(vec![]), &tx()).await;
    assert_eq!(actions(&r), (Action::Allow, None, None, None));
    assert!(r.records.is_empty());
    assert!(obs.is_empty());
    assert!(!r.has_detection());
}

#[tokio::test]
async fn engines_run_in_policy_order_and_pass_allows() {
    let a = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let b = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let (r, _) = run(
        site(vec![
            entry("b-first", Mode::Block, b.clone()),
            entry("a-second", Mode::Detect, a.clone()),
        ]),
        &tx(),
    )
    .await;
    assert_eq!(actions(&r), (Action::Allow, None, None, None));
    let order: Vec<&str> = r.records.iter().map(|r| &*r.config).collect();
    assert_eq!(order, ["b-first", "a-second"]);
    assert_eq!(r.records[0].mode, Mode::Block);
    assert_eq!(r.records[0].engine, "fx");
    assert_eq!(r.records[0].phase, Phase::RequestHeaders);
    assert!(
        r.records
            .iter()
            .all(|r| r.failure.is_none() && r.decision.is_some())
    );
    assert_eq!((a.calls(), b.calls()), (1, 1));
}

#[tokio::test]
async fn enforced_block_ends_the_pipeline() {
    let first = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)).phases(ALL_PHASES));
    let later = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES));
    let s = site(vec![
        entry("blocker", Mode::Block, first.clone()),
        entry("later", Mode::Block, later.clone()),
    ]);
    let s = Site {
        policy: Arc::new(Policy::new(s.policy.entries.clone()).with_block_status(406)),
        ..s
    };
    let tx = tx_with(b"POST", true);
    let (r, obs) = run(s, &tx).await;
    assert_eq!(
        actions(&r),
        (Action::Block, Some(406), Some("blocker"), None)
    );
    assert_eq!(later.calls(), 0, "later engine not called");
    assert_eq!(r.records.len(), 1);
    assert!(r.has_detection());
    // Both declared `log`: both observe, the later one too.
    obs.run(&tx).await;
    assert_eq!(first.observed.lock().unwrap()[0], (Action::Block, Some(1)));
    assert_eq!(later.observed.lock().unwrap()[0], (Action::Block, None));
}

#[tokio::test]
async fn enforced_allow_ends_the_pipeline() {
    let allow = Arc::new(Fx::new(Behave::Verdict(Verdict::Allow)).phases(ALL_PHASES));
    let block = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)).phases(ALL_PHASES));
    let s = Arc::new(site(vec![
        entry("allow-list", Mode::Block, allow.clone()),
        entry("blocker", Mode::Block, block.clone()),
    ]));
    let tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    let step = run.request_headers(&tx).await;
    assert_eq!(
        step,
        Step::Done(Outcome::new(
            Action::Allow,
            None,
            Some(Arc::from("allow-list")),
            None
        )),
        "no body requested after an enforced allow"
    );
    assert_eq!(block.calls(), 0);
}

#[tokio::test]
async fn detect_mode_is_not_enforced() {
    let block = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)));
    let allow = Arc::new(Fx::new(Behave::Verdict(Verdict::Allow)));
    let last = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let (r, _) = run(
        site(vec![
            entry("would-block", Mode::Detect, block),
            entry("would-allow", Mode::Detect, allow),
            entry("last", Mode::Block, last.clone()),
        ]),
        &tx(),
    )
    .await;
    assert_eq!(actions(&r), (Action::Allow, None, None, None));
    assert!(r.would_block);
    assert_eq!(last.calls(), 1, "detect allow does not stop the chain");
    assert_eq!(r.records.len(), 3);
}

#[tokio::test]
async fn off_entries_are_never_called() {
    let off = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)).phases(ALL_PHASES));
    let tx = tx();
    let (r, obs) = run(site(vec![entry("off", Mode::Off, off.clone())]), &tx).await;
    assert_eq!(actions(&r), (Action::Allow, None, None, None));
    assert!(r.records.is_empty());
    assert!(obs.is_empty(), "off entries do not observe");
    assert_eq!(off.calls(), 0);
}

#[tokio::test]
async fn deadline_applies_fail_mode_at_the_deadline() {
    for (fail_mode, action, status) in [
        (FailMode::Open, Action::FailOpen, None),
        (FailMode::Closed, Action::FailClosed, Some(503)),
    ] {
        let hang = Arc::new(Fx::new(Behave::Hang));
        let after = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)));
        let s = site(vec![
            entry("slow", Mode::Detect, hang),
            entry("after", Mode::Block, after.clone()),
        ])
        .with_fail_mode(fail_mode)
        .with_deadline(Duration::from_millis(30));
        let start = Instant::now();
        let (r, _) = run(s, &tx()).await;
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(30), "{took:?}");
        assert!(took < Duration::from_millis(1000), "{took:?}");
        assert_eq!(
            actions(&r),
            (action, status, None, Some(FailureReason::Deadline))
        );
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].failure, Some(FailureReason::Deadline));
        assert!(r.records[0].decision.is_none());
        assert_eq!(after.calls(), 0, "nothing runs after the deadline");
    }
}

#[tokio::test]
async fn deadline_passed_before_an_engine_is_recorded() {
    let e = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let s = Arc::new(site(vec![entry("late", Mode::Block, e.clone())]));
    let tx = tx();
    let mut run = s.start(&tx, Instant::now() - Duration::from_secs(1));
    let Step::Done(outcome) = run.request_headers(&tx).await else {
        panic!("expected done");
    };
    assert_eq!(outcome.failure, Some(FailureReason::Deadline));
    assert_eq!(outcome.action, Action::FailOpen);
    assert_eq!(e.calls(), 0);
    assert_eq!(run.records()[0].failure, Some(FailureReason::Deadline));
    assert_eq!(run.records()[0].duration, Duration::ZERO);
}

#[tokio::test]
async fn engine_deadline_error_ends_the_pipeline() {
    let e = Arc::new(Fx::new(Behave::Error(EngineErrorKind::Deadline)));
    let after = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)));
    let (r, _) = run(
        site(vec![
            entry("e", Mode::Block, e),
            entry("after", Mode::Block, after.clone()),
        ]),
        &tx(),
    )
    .await;
    assert_eq!(r.outcome.failure, Some(FailureReason::Deadline));
    assert_eq!(after.calls(), 0);
}

#[tokio::test]
async fn errors_are_recorded_and_the_chain_goes_on() {
    // A later engine still enforces its verdict.
    let err = Arc::new(Fx::new(Behave::Error(EngineErrorKind::Internal)));
    let block = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)));
    let (r, _) = run(
        site(vec![
            entry("broken", Mode::Block, err.clone()),
            entry("blocker", Mode::Block, block),
        ])
        .with_fail_mode(FailMode::Open),
        &tx(),
    )
    .await;
    assert_eq!(
        actions(&r),
        (Action::Block, Some(403), Some("blocker"), None)
    );
    assert_eq!(r.records[0].failure, Some(FailureReason::EngineError));

    // Without an enforced verdict, the fail mode applies with the first
    // failure's reason.
    for (fail_mode, action) in [
        (FailMode::Open, Action::FailOpen),
        (FailMode::Closed, Action::FailClosed),
    ] {
        let over = Arc::new(Fx::new(Behave::Error(EngineErrorKind::Overloaded)));
        let err = Arc::new(Fx::new(Behave::Error(EngineErrorKind::Internal)));
        let pass = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
        let (r, _) = run(
            site(vec![
                entry("over", Mode::Detect, over),
                entry("err", Mode::Block, err),
                entry("pass", Mode::Block, pass.clone()),
            ])
            .with_fail_mode(fail_mode),
            &tx(),
        )
        .await;
        assert_eq!(r.outcome.action, action);
        assert_eq!(r.outcome.failure, Some(FailureReason::Overloaded));
        assert_eq!(pass.calls(), 1);
        let reasons: Vec<_> = r.records.iter().map(|r| r.failure).collect();
        assert_eq!(
            reasons,
            [
                Some(FailureReason::Overloaded),
                Some(FailureReason::EngineError),
                None
            ]
        );
    }
}

#[tokio::test]
async fn panics_are_isolated() {
    for engine in [
        Arc::new(Fx::new(Behave::PanicAsync)) as Arc<dyn Engine>,
        Arc::new(SyncPanic),
        Arc::new(PanicHealth),
    ] {
        let after = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
        let (r, _) = run(
            site(vec![
                entry("panics", Mode::Block, engine),
                entry("after", Mode::Block, after.clone()),
            ])
            .with_fail_mode(FailMode::Closed),
            &tx(),
        )
        .await;
        assert_eq!(
            actions(&r),
            (
                Action::FailClosed,
                Some(503),
                None,
                Some(FailureReason::EngineError)
            )
        );
        assert_eq!(r.records[0].failure, Some(FailureReason::EngineError));
        assert_eq!(after.calls(), 1);
    }
}

#[tokio::test]
async fn failed_health_skips_the_engine_as_an_error() {
    let mut fx = Fx::new(Behave::Verdict(Verdict::Block));
    fx.health = Health::Failed {
        reason: Cow::Borrowed("model missing"),
    };
    let failed = Arc::new(fx);
    let mut fx = Fx::new(Behave::Verdict(Verdict::Pass));
    fx.health = Health::Degraded {
        reason: Cow::Borrowed("slow"),
    };
    let degraded = Arc::new(fx);
    let (r, _) = run(
        site(vec![
            entry("failed", Mode::Block, failed.clone()),
            entry("degraded", Mode::Block, degraded.clone()),
        ]),
        &tx(),
    )
    .await;
    assert_eq!(failed.calls(), 0);
    assert_eq!(degraded.calls(), 1, "degraded engines are called");
    assert_eq!(
        actions(&r),
        (
            Action::FailOpen,
            None,
            None,
            Some(FailureReason::EngineError)
        )
    );
}

#[tokio::test]
async fn body_is_requested_only_when_needed() {
    let body_engine =
        || Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES)) as Arc<dyn Engine>;
    let headers_only = || Arc::new(Fx::new(Behave::Verdict(Verdict::Pass))) as Arc<dyn Engine>;
    let cases: Vec<(&str, Policy, bool, bool)> = vec![
        (
            "needed",
            Policy::new(vec![entry("b", Mode::Detect, body_engine())]),
            true,
            true,
        ),
        (
            "no body",
            Policy::new(vec![entry("b", Mode::Detect, body_engine())]),
            false,
            false,
        ),
        (
            "inspect off",
            Policy::new(vec![entry("b", Mode::Detect, body_engine())]).with_body(false, 10),
            true,
            false,
        ),
        (
            "no engine declared it",
            Policy::new(vec![entry("h", Mode::Block, headers_only())]),
            true,
            false,
        ),
        (
            "only an off engine declared it",
            Policy::new(vec![entry("b", Mode::Off, body_engine())]),
            true,
            false,
        ),
    ];
    for (name, policy, has_body, want) in cases {
        let s = Arc::new(Site::new("default", Arc::new(policy)));
        let tx = tx_with(b"POST", has_body);
        let mut run = s.start(&tx, Instant::now());
        let step = run.request_headers(&tx).await;
        if want {
            assert_eq!(step, Step::NeedBody { max_bytes: 131_072 }, "{name}");
        } else {
            assert!(matches!(step, Step::Done(_)), "{name}: {step:?}");
        }
    }
}

#[tokio::test]
async fn body_phase_runs_with_scratch_and_observe_sees_it() {
    let e = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES));
    let blocker = Arc::new(
        Fx::new(Behave::Verdict(Verdict::Block)).phases(PhaseSet::single(Phase::RequestBody)),
    );
    let s = Arc::new(site(vec![
        entry("e", Mode::Detect, e.clone()),
        entry("body-blocker", Mode::Block, blocker.clone()),
    ]));
    let mut tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    assert!(matches!(
        run.request_headers(&tx).await,
        Step::NeedBody { .. }
    ));
    assert_eq!(blocker.calls(), 0, "not called in request_headers");
    let outcome = run
        .request_body(&mut tx, Bytes::from_static(b"a=1"), BodyState::Complete)
        .await;
    assert_eq!(outcome.action, Action::Block);
    assert_eq!(outcome.config.as_deref(), Some("body-blocker"));
    assert_eq!(&tx.body()[..], b"a=1");
    let (r, obs) = run.finish();
    let phases: Vec<_> = r.records.iter().map(|r| (&*r.config, r.phase)).collect();
    assert_eq!(
        phases,
        [
            ("e", Phase::RequestHeaders),
            ("e", Phase::RequestBody),
            ("body-blocker", Phase::RequestBody)
        ]
    );
    let seen: Vec<_> = e.seen.lock().unwrap().iter().map(|s| s.2).collect();
    assert_eq!(seen, [None, Some(1)], "scratch kept between phases");
    assert!(obs.run(&tx).await.is_empty());
    assert_eq!(e.observed.lock().unwrap()[..], [(Action::Block, Some(2))]);
    assert!(
        blocker.observed.lock().unwrap().is_empty(),
        "no log phase declared"
    );
}

#[tokio::test]
async fn expire_applies_the_fail_mode() {
    let e = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES));
    let s = Arc::new(site(vec![entry("e", Mode::Block, e)]).with_fail_mode(FailMode::Closed));
    let tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    assert!(matches!(
        run.request_headers(&tx).await,
        Step::NeedBody { .. }
    ));
    let outcome = run.expire();
    assert_eq!(outcome.action, Action::FailClosed);
    assert_eq!(outcome.failure, Some(FailureReason::Deadline));
    // Ended: a late body changes nothing.
    let mut tx = tx;
    let again = run
        .request_body(&mut tx, Bytes::from_static(b"x"), BodyState::Complete)
        .await;
    assert_eq!(again, outcome);
    assert!(tx.body().is_empty());
    assert_eq!(run.expire(), outcome);
}

/// Spec 3.6: the deadline is paused while the body is uploaded; the body
/// phase gets the budget that was left at `NeedBody`.
#[tokio::test]
async fn deadline_is_paused_while_waiting_for_the_body() {
    let blocker = Arc::new(
        Fx::new(Behave::Verdict(Verdict::Block)).phases(PhaseSet::single(Phase::RequestBody)),
    );
    let s = Arc::new(
        site(vec![entry("b", Mode::Block, blocker.clone())])
            .with_fail_mode(FailMode::Closed)
            .with_deadline(Duration::from_millis(30)),
    );
    let mut tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    assert!(matches!(
        run.request_headers(&tx).await,
        Step::NeedBody { .. }
    ));
    let before = run.deadline();
    tokio::time::sleep(Duration::from_millis(80)).await; // a slow upload
    assert!(
        run.deadline() >= before + Duration::from_millis(80),
        "paused"
    );
    let outcome = run
        .request_body(&mut tx, Bytes::from_static(b"a=1"), BodyState::Complete)
        .await;
    assert_eq!(outcome.action, Action::Block);
    assert_eq!(outcome.failure, None);
    assert_eq!(blocker.calls(), 1);

    // After the body arrives the clock runs again: an engine that hangs in
    // the body phase gets the fail mode once the rest of the budget is gone.
    let hang = Arc::new(Fx::new(Behave::Hang).phases(PhaseSet::single(Phase::RequestBody)));
    let s = Arc::new(
        site(vec![entry("h", Mode::Block, hang)])
            .with_fail_mode(FailMode::Closed)
            .with_deadline(Duration::from_millis(30)),
    );
    let mut tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    assert!(matches!(
        run.request_headers(&tx).await,
        Step::NeedBody { .. }
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let start = Instant::now();
    let outcome = run
        .request_body(&mut tx, Bytes::from_static(b"a=1"), BodyState::Complete)
        .await;
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(15) && took < Duration::from_millis(1000),
        "{took:?}"
    );
    assert_eq!(outcome.action, Action::FailClosed);
    assert_eq!(outcome.failure, Some(FailureReason::Deadline));
}

#[tokio::test]
async fn observe_covers_failed_engines_and_isolates_panics() {
    let failing = Arc::new(Fx::new(Behave::Error(EngineErrorKind::Internal)).phases(ALL_PHASES));
    let mut p = Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES);
    p.panic_in_observe = true;
    let panics = Arc::new(p);
    let tx = tx();
    let (r, obs) = run(
        site(vec![
            entry("failing", Mode::Detect, failing.clone()),
            entry("panics", Mode::Detect, panics),
        ]),
        &tx,
    )
    .await;
    assert_eq!(r.outcome.action, Action::FailOpen);
    assert!(!obs.is_empty());
    assert!(format!("{obs:?}").contains("entries: 2"));
    let panicked = obs.run(&tx).await;
    assert_eq!(panicked, [Arc::<str>::from("panics")]);
    assert_eq!(
        failing.observed.lock().unwrap()[..],
        [(Action::FailOpen, Some(1))]
    );
}

#[tokio::test]
async fn finish_before_the_end_allows() {
    let e = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let s = Arc::new(site(vec![entry("e", Mode::Block, e.clone())]));
    let run = s.start(&tx(), Instant::now());
    assert!(run.outcome().is_none());
    assert_eq!(&**run.site().name(), "default");
    assert!(format!("{run:?}").starts_with("Run"));
    let (r, _) = run.finish();
    assert_eq!(r.outcome.action, Action::Allow);
    assert_eq!(e.calls(), 0);
}

fn exception(
    configs: &[&str],
    path: Option<(PathMatchKind, &'static str)>,
    method: Option<&'static str>,
    field: Option<(LocationKind, &'static str)>,
    action: ExceptionAction,
) -> Exception {
    Exception::new(
        "x",
        configs.iter().map(|c| Arc::from(*c)).collect(),
        ExceptionMatch {
            path: path.map(|(k, v)| PathMatch::new(k, Bytes::from_static(v.as_bytes())).unwrap()),
            method: method.map(|m| Bytes::from_static(m.as_bytes())),
            field: field.map(|(k, n)| FieldRef::new(k, Bytes::from_static(n.as_bytes())).unwrap()),
        },
        action,
    )
    .unwrap()
}

/// Runs a two-engine site (`a` blocks, `b` passes) with `exceptions` and
/// returns which engines were called and how many excluded fields each saw.
async fn with_exceptions(
    exceptions: Vec<Exception>,
    tx: &Transaction,
) -> (Report, Vec<usize>, Vec<Vec<usize>>) {
    let a = Arc::new(Fx::new(Behave::Verdict(Verdict::Block)));
    let b = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)));
    let s = site(vec![
        entry("b", Mode::Detect, b.clone()),
        entry("a", Mode::Block, a.clone()),
    ])
    .with_exceptions(exceptions);
    let (r, _) = run(s, tx).await;
    let excluded = |f: &Fx| f.seen.lock().unwrap().iter().map(|s| s.1).collect();
    (
        r,
        vec![a.calls(), b.calls()],
        vec![excluded(&a), excluded(&b)],
    )
}

#[tokio::test]
async fn skip_engine_by_path_and_method() {
    let skip_health = || {
        exception(
            &["a"],
            Some((PathMatchKind::Prefix, "/health/")),
            None,
            None,
            ExceptionAction::SkipEngine,
        )
    };
    let (r, calls, _) = with_exceptions(vec![skip_health()], &tx_at(b"GET", "/health/live")).await;
    assert_eq!(calls, [0, 1]);
    assert_eq!(r.outcome.action, Action::Allow);

    let (r, calls, _) = with_exceptions(vec![skip_health()], &tx_at(b"GET", "/admin")).await;
    assert_eq!(calls, [1, 1]);
    assert_eq!(r.outcome.action, Action::Block);

    // Dot segments never match (C3, issue #49).
    for path in ["/health/../admin", "/health/./x", "/health/x/.."] {
        let (r, calls, _) = with_exceptions(vec![skip_health()], &tx_at(b"GET", path)).await;
        assert_eq!(calls, [1, 1], "{path}");
        assert_eq!(r.outcome.action, Action::Block, "{path}");
    }

    // No path field (no normaliser yet): a path condition never matches.
    let (_, calls, _) = with_exceptions(vec![skip_health()], &tx()).await;
    assert_eq!(calls, [1, 1]);

    let skip_options = exception(
        &["a", "b"],
        None,
        Some("OPTIONS"),
        None,
        ExceptionAction::SkipEngine,
    );
    let (r, calls, _) = with_exceptions(vec![skip_options.clone()], &tx_at(b"OPTIONS", "/")).await;
    assert_eq!(calls, [0, 0]);
    assert!(r.records.is_empty());
    let (_, calls, _) = with_exceptions(vec![skip_options], &tx_at(b"GET", "/")).await;
    assert_eq!(calls, [1, 1]);

    // Path and method must both hold.
    let both = exception(
        &["a"],
        Some((PathMatchKind::Exact, "/upload")),
        Some("POST"),
        None,
        ExceptionAction::SkipEngine,
    );
    let (_, calls, _) = with_exceptions(vec![both.clone()], &tx_at(b"POST", "/upload")).await;
    assert_eq!(calls, [0, 1]);
    let (_, calls, _) = with_exceptions(vec![both], &tx_at(b"GET", "/upload")).await;
    assert_eq!(calls, [1, 1]);
}

#[tokio::test]
async fn skip_engine_with_a_field_condition() {
    let skip_if_q = |name| {
        exception(
            &["a"],
            None,
            None,
            Some((LocationKind::Query, name)),
            ExceptionAction::SkipEngine,
        )
    };
    let (_, calls, _) = with_exceptions(vec![skip_if_q("q")], &tx_at(b"GET", "/")).await;
    assert_eq!(calls, [0, 1]);
    let (_, calls, _) = with_exceptions(vec![skip_if_q("other")], &tx_at(b"GET", "/")).await;
    assert_eq!(calls, [1, 1]);
}

#[tokio::test]
async fn exclude_field_hides_fields_from_listed_configs_only() {
    let ex = |path| {
        exception(
            &["a"],
            path,
            None,
            Some((LocationKind::Query, "q")),
            ExceptionAction::ExcludeField,
        )
    };
    let (_, calls, excluded) = with_exceptions(vec![ex(None)], &tx_at(b"GET", "/")).await;
    assert_eq!(calls, [1, 1]);
    assert_eq!(excluded, [vec![1], vec![0]]);

    // The same field twice is listed once.
    let (_, _, excluded) = with_exceptions(vec![ex(None), ex(None)], &tx_at(b"GET", "/")).await;
    assert_eq!(excluded, [vec![1], vec![0]]);

    let scoped = ex(Some((PathMatchKind::Pattern, "/api/*")));
    let (_, _, excluded) = with_exceptions(vec![scoped.clone()], &tx_at(b"GET", "/api/x")).await;
    assert_eq!(excluded, [vec![1], vec![0]]);
    let (_, _, excluded) = with_exceptions(vec![scoped.clone()], &tx_at(b"GET", "/web")).await;
    assert_eq!(excluded, [vec![0], vec![0]]);
    let (_, _, excluded) = with_exceptions(vec![scoped], &tx_at(b"GET", "/api/../x")).await;
    assert_eq!(excluded, [vec![0], vec![0]]);
}

#[tokio::test]
async fn exceptions_for_other_configs_are_ignored() {
    let ex = exception(
        &["not-in-policy"],
        None,
        Some("GET"),
        None,
        ExceptionAction::SkipEngine,
    );
    let (_, calls, _) = with_exceptions(vec![ex], &tx_at(b"GET", "/")).await;
    assert_eq!(calls, [1, 1]);
}

#[tokio::test]
async fn skipped_engines_do_not_observe() {
    let e = Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES));
    let tx = tx_at(b"GET", "/");
    let s = site(vec![entry("e", Mode::Detect, e)]).with_exceptions(vec![exception(
        &["e"],
        None,
        Some("GET"),
        None,
        ExceptionAction::SkipEngine,
    )]);
    let (_, obs) = run(s, &tx).await;
    assert!(obs.is_empty());
}

#[test]
fn sites_resolve_with_default_fallback() {
    let p = Arc::new(Policy::new(vec![]));
    let shop = Arc::new(Site::new("shop", p.clone()));
    let sites = Sites::new(1, [shop.clone()]);
    assert!(Arc::ptr_eq(sites.resolve("shop").unwrap(), &shop));
    assert!(sites.resolve("blog").is_none(), "no default site");
    assert!(sites.start("blog", &tx(), Instant::now()).is_none());
    let default = Arc::new(Site::new(DEFAULT_SITE, p));
    let sites = Sites::new(7, [shop, default.clone()]);
    assert_eq!(sites.revision(), 7);
    assert!(Arc::ptr_eq(sites.resolve("blog").unwrap(), &default));
    assert_eq!(default.deadline(), DEFAULT_DEADLINE);
    assert_eq!(default.fail_mode(), FailMode::Open);
    assert_eq!(default.policy().block_status(), DEFAULT_BLOCK_STATUS);
    assert_eq!(
        default.policy().body_max_bytes(),
        Some(DEFAULT_BODY_MAX_BYTES)
    );
}

#[test]
fn entry_reads_phases_once() {
    let e = entry(
        "e",
        Mode::Detect,
        Arc::new(Fx::new(Behave::Verdict(Verdict::Pass)).phases(ALL_PHASES)),
    );
    assert_eq!(e.phases(), ALL_PHASES);
    assert_eq!(
        (&**e.config(), e.kind(), e.mode()),
        ("e", "fx", Mode::Detect)
    );
    assert!(format!("{e:?}").contains("RequestBody"));
    assert_eq!(e.engine().health(), Health::Ready);
}

#[tokio::test]
#[cfg_attr(debug_assertions, should_panic(expected = "returned reason"))]
async fn foreign_reasons_are_counted() {
    let mut fx = Fx::new(Behave::Verdict(Verdict::Pass));
    fx.reason = Reason::from_static("other.code");
    let (r, _) = run(site(vec![entry("e", Mode::Detect, Arc::new(fx))]), &tx()).await;
    assert_eq!(r.foreign_reasons, 1);
}

#[test]
fn futures_are_send() {
    fn send<T: Send>(_: T) {}
    let s = Arc::new(site(vec![]));
    let mut tx = tx();
    let mut run = s.start(&tx, Instant::now());
    send(run.request_headers(&tx));
    send(run.request_body(&mut tx, Bytes::new(), BodyState::None));
    let (_, obs) = s.start(&tx, Instant::now()).finish();
    send(obs.run(&tx));
}

/// R1: an engine that does not yield and answers after the deadline gets
/// the fail mode, whatever its verdict, also as the last engine.
#[tokio::test]
async fn late_answers_get_the_fail_mode() {
    for verdict in [Verdict::Pass, Verdict::Block, Verdict::Allow] {
        for (fail_mode, action) in [
            (FailMode::Open, Action::FailOpen),
            (FailMode::Closed, Action::FailClosed),
        ] {
            let busy = Arc::new(Fx::new(Behave::Busy(Duration::from_millis(40), verdict)));
            let s = site(vec![entry("busy", Mode::Block, busy)])
                .with_fail_mode(fail_mode)
                .with_deadline(Duration::from_millis(10));
            let (r, _) = run(s, &tx()).await;
            assert_eq!(r.outcome.action, action, "{verdict:?}");
            assert_eq!(r.outcome.failure, Some(FailureReason::Deadline));
            assert_eq!(r.records.len(), 1);
            assert_eq!(r.records[0].failure, Some(FailureReason::Deadline));
            assert!(r.records[0].decision.is_none(), "late decision dropped");
            assert!(r.records[0].duration >= Duration::from_millis(40));
        }
    }
}

/// R4: a panic while the timed-out engine future is dropped stays inside.
#[tokio::test]
async fn panic_while_dropping_a_timed_out_engine_is_contained() {
    let e = Arc::new(Fx::new(Behave::HangPanicOnDrop));
    let s = site(vec![entry("e", Mode::Block, e)]).with_deadline(Duration::from_millis(10));
    let (r, _) = run(s, &tx()).await;
    assert_eq!(r.outcome.failure, Some(FailureReason::Deadline));
}

/// R5: dropping a phase future mid-engine never ends in `allow`.
#[tokio::test]
async fn interrupted_run_gets_the_fail_mode() {
    let hang = Arc::new(Fx::new(Behave::Hang).phases(ALL_PHASES));
    let s = Arc::new(
        site(vec![entry("hang", Mode::Detect, hang.clone())])
            .with_fail_mode(FailMode::Closed)
            .with_deadline(Duration::from_secs(10)),
    );
    let tx = tx();
    let mut run = s.start(&tx, Instant::now());
    let cut = tokio::time::timeout(Duration::from_millis(5), run.request_headers(&tx)).await;
    assert!(cut.is_err(), "the phase future was dropped");
    let (r, obs) = run.finish();
    assert_eq!(
        actions(&r),
        (
            Action::FailClosed,
            Some(503),
            None,
            Some(FailureReason::EngineError)
        )
    );
    assert_eq!(r.records.len(), 1);
    assert_eq!(r.records[0].failure, Some(FailureReason::EngineError));
    assert_eq!(&*r.records[0].config, "hang");
    // It still observes, with no scratch (lost with the dropped call).
    obs.run(&tx).await;
    assert_eq!(
        hang.observed.lock().unwrap()[..],
        [(Action::FailClosed, None)]
    );

    // Past the deadline, the reason is `deadline`; `expire` settles it too.
    let s = Arc::new(
        site(vec![entry(
            "hang",
            Mode::Block,
            Arc::new(Fx::new(Behave::Hang)),
        )])
        .with_deadline(Duration::from_millis(20)),
    );
    let mut run = s.start(&tx, Instant::now());
    let _ = tokio::time::timeout(Duration::from_millis(5), run.request_headers(&tx)).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let outcome = run.expire();
    assert_eq!(outcome.failure, Some(FailureReason::Deadline));
    assert_eq!(run.records()[0].failure, Some(FailureReason::Deadline));
}

/// An engine that writes scratch and then panics in `request_headers`.
struct ScratchThenPanic {
    seen: Mutex<Vec<Option<u32>>>,
}

#[async_trait]
impl Engine for ScratchThenPanic {
    fn phases(&self) -> PhaseSet {
        ALL_PHASES
    }
    async fn inspect(
        &self,
        phase: Phase,
        _: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        self.seen.lock().unwrap().push(cx.scratch::<u32>().copied());
        cx.set_scratch(99u32);
        if phase == Phase::RequestHeaders {
            panic!("half-written scratch");
        }
        Ok(Decision::new(
            Verdict::Pass,
            Score::ZERO,
            Reason::from_static("fx.test"),
            "fixture",
        ))
    }
    async fn observe(&self, _: &Transaction, _: &Outcome, cx: &mut EngineCx<'_>) {
        self.seen.lock().unwrap().push(cx.scratch::<u32>().copied());
    }
    fn health(&self) -> Health {
        Health::Ready
    }
}

/// R6: scratch written before a panic is not reused.
#[tokio::test]
async fn scratch_of_a_panicked_engine_is_dropped() {
    let e = Arc::new(ScratchThenPanic {
        seen: Mutex::new(Vec::new()),
    });
    let s = Arc::new(site(vec![entry("e", Mode::Detect, e.clone())]));
    let mut tx = tx_with(b"POST", true);
    let mut run = s.start(&tx, Instant::now());
    assert!(matches!(
        run.request_headers(&tx).await,
        Step::NeedBody { .. }
    ));
    run.request_body(&mut tx, Bytes::from_static(b"x"), BodyState::Complete)
        .await;
    let (_, obs) = run.finish();
    obs.run(&tx).await;
    assert_eq!(e.seen.lock().unwrap()[..], [None, None, Some(99)]);
}

/// C2: the revision travels with the sites into the report.
#[tokio::test]
async fn report_carries_the_revision() {
    let sites = Sites::new(42, [Arc::new(site(vec![]))]);
    let tx = tx();
    let mut run_ = sites.start("anything", &tx, Instant::now()).unwrap();
    assert_eq!(run_.revision(), 42);
    run_.request_headers(&tx).await;
    let (r, _) = run_.finish();
    assert_eq!(r.revision, 42);
    let (r, _) = run(site(vec![]), &tx).await;
    assert_eq!(r.revision, 0, "Site::start has no revision");
}
