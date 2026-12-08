//! The policy pipeline: runs a transaction through a site's engines and
//! turns their decisions into the final action (spec 3.5, 3.6, 6.4).
//!
//! The daemon builds the runtime form of its resources once per activated
//! configuration: an [`EngineEntry`] per policy entry, a [`Policy`], the
//! [`Exception`]s, a [`Site`] per `Site` resource and [`Sites`] to resolve the
//! name a connector sends. All of them are immutable; a configuration change
//! builds new ones and swaps the pointer, and transactions in flight finish
//! on the old ones (spec 4.1 rule 1).
//!
//! A transaction then goes through a [`Run`]:
//!
//! 1. [`Sites::start`] resolves the site, records the configuration's
//!    revision, applies the exceptions that depend only on the method and
//!    path, and fixes the deadline.
//! 2. [`Run::request_headers`] runs phase `request_headers` and answers
//!    either [`Step::Done`] with the outcome, or [`Step::NeedBody`].
//! 3. On `NeedBody`, the daemon fetches the body and calls
//!    [`Run::request_body`], which runs phase `request_body` and returns the
//!    outcome. The deadline is paused while the daemon waits for the body;
//!    if no body frame arrives for [`BODY_WAIT`], the daemon calls
//!    [`Run::expire`] instead.
//! 4. [`Run::finish`] hands over the [`Report`] (for the event and metrics)
//!    and an [`Observer`] that runs phase `log` off the request path.
//!
//! The rules, in short (details in `dev-docs/pipeline.md`):
//!
//! - Engines run one after another in policy order. Mode `off` entries are
//!   never called. The first enforced `block` or `allow` (mode `block`) ends
//!   the pipeline for all remaining phases. In mode `detect`, a `block` sets
//!   [`Report::would_block`] and an `allow` changes nothing.
//! - Every engine call is bounded by the transaction deadline: at the
//!   deadline the pipeline drops the engine's future and applies the site's
//!   fail mode with reason `deadline` at once. An answer that arrives after
//!   the deadline (an engine that did not yield) is discarded the same way.
//! - An engine that returns an error, panics or reports `failed` health is
//!   recorded with its failure reason, and the chain goes on, so that a
//!   later engine can still enforce a verdict. If none does, the fail mode
//!   applies with the first failure's reason when the pipeline ends
//!   (decision 0007).
//! - A panic in an engine never leaves the pipeline: it is caught and
//!   recorded as `engine_error`, and the engine's scratch state is dropped.
//! - A run whose phase future was dropped mid-engine ends in the fail mode,
//!   never in `allow` (see [`Run`]).
//!
//! The pipeline needs a tokio runtime with the time driver enabled: it uses
//! a tokio timer for the deadline. Engines themselves stay runtime-agnostic
//! (contract C1).

mod exception;
mod guard;

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::decision::{Decision, Verdict};
use crate::engine::{Engine, EngineCx, EngineError, EngineErrorKind, Health, Outcome};
use crate::normalised::FieldRef;
use crate::phase::{Phase, PhaseSet};
use crate::policy::{Action, FailMode, FailureReason, Mode};
use crate::transaction::{BodyState, Transaction};

pub use exception::{
    Exception, ExceptionAction, ExceptionMatch, InvalidException, MAX_PATH_MATCH_BYTES, PathMatch,
    PathMatchKind,
};

/// The default transaction deadline (spec 3.6, `Site.deadline_ms`).
pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(20);
/// The idle limit while waiting for the request body after
/// [`Step::NeedBody`] (spec 3.6): the longest gap before the first body
/// frame and between two body frames, like nginx's `client_body_timeout`.
/// The deadline is paused during the wait; past this limit the daemon calls
/// [`Run::expire`].
pub const BODY_WAIT: Duration = Duration::from_secs(60);
/// The default largest body prefix inspected (`Policy.body.max_bytes`).
pub const DEFAULT_BODY_MAX_BYTES: u64 = 131_072;
/// The default status of a block response (`Policy.block.status`).
pub const DEFAULT_BLOCK_STATUS: u16 = 403;
/// The status sent when fail mode `closed` applies (spec 3.6).
pub const FAIL_CLOSED_STATUS: u16 = 503;
/// The name of the site used for an unknown site name (spec 6.3 rule 4).
pub const DEFAULT_SITE: &str = "default";

/// One engine entry of a policy: an engine config's built instance and the
/// mode it runs in (spec 3.5).
#[derive(Clone)]
pub struct EngineEntry {
    config: Arc<str>,
    kind: &'static str,
    mode: Mode,
    engine: Arc<dyn Engine>,
    phases: PhaseSet,
}

impl EngineEntry {
    /// An entry for the instance `engine` built from the engine config
    /// `config`, whose engine kind is `kind`
    /// ([`EngineFactory::kind`](crate::EngineFactory::kind)).
    ///
    /// Reads [`Engine::phases`] once, here: an instance is immutable, so its
    /// phases are too. Call it where blocking is allowed (activation), not
    /// on the request path.
    pub fn new(
        config: impl Into<Arc<str>>,
        kind: &'static str,
        mode: Mode,
        engine: Arc<dyn Engine>,
    ) -> Self {
        // A panicking `phases()` makes an entry that is never called; the
        // daemon sees the same panic when it lists the engines.
        let phases = guard::call(|| engine.phases()).unwrap_or(PhaseSet::EMPTY);
        EngineEntry {
            config: config.into(),
            kind,
            mode,
            engine,
            phases,
        }
    }

    /// The engine config's name.
    pub fn config(&self) -> &Arc<str> {
        &self.config
    }

    /// The engine kind.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// The mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The instance.
    pub fn engine(&self) -> &Arc<dyn Engine> {
        &self.engine
    }

    /// The phases the instance declared.
    pub fn phases(&self) -> PhaseSet {
        self.phases
    }
}

impl fmt::Debug for EngineEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineEntry")
            .field("config", &self.config)
            .field("kind", &self.kind)
            .field("mode", &self.mode)
            .field("phases", &self.phases)
            .finish_non_exhaustive()
    }
}

/// A policy as the pipeline runs it (`Policy` resource, spec 6.3).
#[derive(Debug, Clone)]
pub struct Policy {
    entries: Vec<EngineEntry>,
    body_inspect: bool,
    body_max_bytes: u64,
    block_status: u16,
}

impl Policy {
    /// A policy running `entries` in order, with the resource defaults:
    /// body inspection on, [`DEFAULT_BODY_MAX_BYTES`],
    /// [`DEFAULT_BLOCK_STATUS`].
    pub fn new(entries: Vec<EngineEntry>) -> Self {
        Policy {
            entries,
            body_inspect: true,
            body_max_bytes: DEFAULT_BODY_MAX_BYTES,
            block_status: DEFAULT_BLOCK_STATUS,
        }
    }

    /// Sets `body.inspect` and `body.max_bytes`. `inspect: false` turns body
    /// inspection off; the daemon rejects a `max_bytes` of 0 (C3 schema).
    #[must_use]
    pub fn with_body(mut self, inspect: bool, max_bytes: u64) -> Self {
        self.body_inspect = inspect;
        self.body_max_bytes = max_bytes;
        self
    }

    /// Sets `block.status`.
    #[must_use]
    pub fn with_block_status(mut self, status: u16) -> Self {
        self.block_status = status;
        self
    }

    /// The entries, in the order they run.
    pub fn entries(&self) -> &[EngineEntry] {
        &self.entries
    }

    /// The status of a block response.
    pub fn block_status(&self) -> u16 {
        self.block_status
    }

    /// The largest body prefix requested, if body inspection is on.
    pub fn body_max_bytes(&self) -> Option<u64> {
        self.body_inspect.then_some(self.body_max_bytes)
    }
}

/// An exception resolved against a site's policy.
#[derive(Debug, Clone)]
struct SiteException {
    exception: Exception,
    /// Indices of the policy entries it applies to.
    entries: Vec<usize>,
}

/// A site as the pipeline runs it (`Site` resource, spec 6.3): its policy,
/// fail mode, deadline and exceptions.
#[derive(Debug, Clone)]
pub struct Site {
    name: Arc<str>,
    policy: Arc<Policy>,
    fail_mode: FailMode,
    deadline: Duration,
    exceptions: Vec<SiteException>,
}

impl Site {
    /// A site named `name` using `policy`, with the resource defaults: fail
    /// mode `open`, [`DEFAULT_DEADLINE`], no exceptions.
    pub fn new(name: impl Into<Arc<str>>, policy: Arc<Policy>) -> Self {
        Site {
            name: name.into(),
            policy,
            fail_mode: FailMode::Open,
            deadline: DEFAULT_DEADLINE,
            exceptions: Vec::new(),
        }
    }

    /// Sets the fail mode.
    #[must_use]
    pub fn with_fail_mode(mut self, fail_mode: FailMode) -> Self {
        self.fail_mode = fail_mode;
        self
    }

    /// Sets the deadline, counted from receipt of the request headers.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Sets the site's exceptions. An exception's config names that are not
    /// in the policy are ignored (the daemon validates references).
    #[must_use]
    pub fn with_exceptions(mut self, exceptions: Vec<Exception>) -> Self {
        let policy = &self.policy;
        self.exceptions = exceptions
            .into_iter()
            .map(|exception| {
                let entries = policy
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| exception.configs().contains(&e.config))
                    .map(|(i, _)| i)
                    .collect();
                SiteException { exception, entries }
            })
            .collect();
        self
    }

    /// The site's name.
    pub fn name(&self) -> &Arc<str> {
        &self.name
    }

    /// The policy.
    pub fn policy(&self) -> &Arc<Policy> {
        &self.policy
    }

    /// The fail mode.
    pub fn fail_mode(&self) -> FailMode {
        self.fail_mode
    }

    /// The deadline.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Starts the pipeline for `tx`, whose headers arrived at `received`.
    ///
    /// Applies every exception whose path and method conditions hold:
    /// `skip_engine` without a field skips its configs now; with a field it
    /// skips them from the first phase whose view has that field;
    /// `exclude_field` lists the field in the configs' excluded fields.
    ///
    /// The run's revision is 0; the daemon uses [`Sites::start`], which
    /// records the configuration's revision.
    pub fn start(self: &Arc<Self>, tx: &Transaction, received: Instant) -> Run {
        self.start_at(tx, received, 0)
    }

    fn start_at(self: &Arc<Self>, tx: &Transaction, received: Instant, revision: u64) -> Run {
        let mut entries: Vec<EntryState> = (0..self.policy.entries.len())
            .map(|_| EntryState::default())
            .collect();
        let mut field_skips = Vec::new();
        if !self.exceptions.is_empty() {
            let method = &tx.request().method[..];
            let needs_path = self
                .exceptions
                .iter()
                .any(|e| e.exception.matcher().path.is_some());
            let path = if needs_path {
                exception::path_of(tx.parsed())
            } else {
                None
            };
            for (i, se) in self.exceptions.iter().enumerate() {
                let m = se.exception.matcher();
                if !m.matches_request(method, path) {
                    continue;
                }
                match (se.exception.action(), &m.field) {
                    (ExceptionAction::SkipEngine, None) => {
                        se.entries.iter().for_each(|&e| entries[e].skipped = true);
                    }
                    (ExceptionAction::SkipEngine, Some(_)) => field_skips.push(i),
                    (ExceptionAction::ExcludeField, Some(field)) => {
                        for &e in &se.entries {
                            if !entries[e].excluded.contains(field) {
                                entries[e].excluded.push(field.clone());
                            }
                        }
                    }
                    // `Exception::new` rejects it.
                    (ExceptionAction::ExcludeField, None) => {}
                }
            }
        }
        Run {
            site: Arc::clone(self),
            revision,
            received,
            current: None,
            deadline: received + self.deadline,
            paused: None,
            entries,
            field_skips,
            records: Vec::with_capacity(self.policy.entries.len()),
            outcome: None,
            failure: None,
            would_block: false,
            foreign_reasons: 0,
        }
    }
}

/// The sites of one configuration, by name.
#[derive(Debug, Clone, Default)]
pub struct Sites {
    revision: u64,
    sites: HashMap<Arc<str>, Arc<Site>>,
}

impl Sites {
    /// The sites `sites` of configuration revision `revision` (spec 6.5).
    /// Names are unique (the daemon checks); a later site with the same name
    /// replaces an earlier one.
    ///
    /// The revision travels with the sites, so one pointer swap changes
    /// both, and every [`Report`] carries exactly the revision its sites
    /// came from (spec 11.2 case 4).
    pub fn new(revision: u64, sites: impl IntoIterator<Item = Arc<Site>>) -> Self {
        Sites {
            revision,
            sites: sites
                .into_iter()
                .map(|s| (Arc::clone(&s.name), s))
                .collect(),
        }
    }

    /// The site for the name a connector sent: the site of that name, else
    /// the site named [`DEFAULT_SITE`], else `None`, in which case the
    /// daemon allows the request and counts it (spec 6.3 rule 4).
    pub fn resolve(&self, name: &str) -> Option<&Arc<Site>> {
        self.sites
            .get(name)
            .or_else(|| self.sites.get(DEFAULT_SITE))
    }

    /// The configuration revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Resolves the site for the name a connector sent ([`resolve`]) and
    /// starts the pipeline there ([`Site::start`]), recording this
    /// configuration's revision in the run. `None` when no site resolves.
    ///
    /// [`resolve`]: Self::resolve
    pub fn start(&self, name: &str, tx: &Transaction, received: Instant) -> Option<Run> {
        let site = self.resolve(name)?;
        Some(site.start_at(tx, received, self.revision))
    }
}

/// Per-transaction state of one policy entry.
#[derive(Default)]
struct EntryState {
    skipped: bool,
    excluded: Vec<FieldRef>,
    scratch: Option<Box<dyn Any + Send>>,
}

/// What one engine entry did in one phase (C3 `EngineDecision`).
#[derive(Debug, Clone, PartialEq)]
pub struct EngineRecord {
    /// The engine config's name.
    pub config: Arc<str>,
    /// The engine kind.
    pub engine: &'static str,
    /// The entry's mode.
    pub mode: Mode,
    /// The phase.
    pub phase: Phase,
    /// How long the call took; zero if the engine was not called.
    pub duration: Duration,
    /// The decision, when the engine produced one.
    pub decision: Option<Decision>,
    /// Why there is no decision, when there is none.
    pub failure: Option<FailureReason>,
}

/// The answer to [`Run::request_headers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The pipeline has ended; send this outcome.
    Done(Outcome),
    /// Fetch at most `max_bytes` of the body, then call
    /// [`Run::request_body`].
    NeedBody {
        /// The largest body prefix to request (`Policy.body.max_bytes`).
        max_bytes: u64,
    },
}

/// The pipeline of one transaction. Built by [`Sites::start`] (or
/// [`Site::start`]).
///
/// **Cancellation.** Dropping the future of [`request_headers`] or
/// [`request_body`] while an engine runs (the connector went away, an outer
/// `select!`) leaves the run interrupted: the engine's future is dropped
/// with it, and the next call to [`request_body`], [`expire`] or
/// [`finish`] records that engine with reason `deadline` (if the deadline
/// has passed) or `engine_error`, and applies the fail mode. An interrupted
/// run never reports `allow`.
///
/// [`request_headers`]: Self::request_headers
/// [`request_body`]: Self::request_body
/// [`expire`]: Self::expire
/// [`finish`]: Self::finish
pub struct Run {
    site: Arc<Site>,
    revision: u64,
    received: Instant,
    /// The engine call in progress: entry index, phase, start. Still set
    /// after the call only if its future was dropped mid-call.
    current: Option<(usize, Phase, Instant)>,
    deadline: Instant,
    /// When the deadline was paused for the body wait (after `NeedBody`).
    paused: Option<Instant>,
    entries: Vec<EntryState>,
    /// Indices into `site.exceptions` of matched `skip_engine` exceptions
    /// with a field condition.
    field_skips: Vec<usize>,
    records: Vec<EngineRecord>,
    outcome: Option<Outcome>,
    failure: Option<FailureReason>,
    would_block: bool,
    foreign_reasons: u32,
}

impl fmt::Debug for Run {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Run")
            .field("site", &self.site.name)
            .field("deadline", &self.deadline)
            .field("records", &self.records)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl Run {
    /// The site that handles the transaction (after the `default`
    /// fallback).
    pub fn site(&self) -> &Arc<Site> {
        &self.site
    }

    /// The configuration revision the run belongs to (0 when started with
    /// [`Site::start`]).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// When the transaction's deadline passes. While the deadline is paused
    /// for the body wait, the answer is the deadline if the body arrived
    /// now: the budget left is kept, not spent.
    pub fn deadline(&self) -> Instant {
        match self.paused {
            Some(at) => self.deadline + at.elapsed(),
            None => self.deadline,
        }
    }

    /// Ends the body-wait pause: the time spent waiting moves the deadline
    /// later by as much.
    fn resume_deadline(&mut self) {
        if let Some(at) = self.paused.take() {
            self.deadline += at.elapsed();
        }
    }

    /// The outcome, once the pipeline has ended.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    /// The records so far, in the order the engines ran.
    pub fn records(&self) -> &[EngineRecord] {
        &self.records
    }

    /// Runs phase `request_headers`.
    ///
    /// Answers [`Step::NeedBody`] only if the request has a body, the policy
    /// inspects bodies, and an entry that is not `off` or skipped declared
    /// `request_body` (spec 3.5 rule 2); otherwise the pipeline ends.
    ///
    /// Needs a tokio runtime with the time driver enabled (the deadline
    /// timer). See [`Run`] for what happens if the future is dropped.
    pub async fn request_headers(&mut self, tx: &Transaction) -> Step {
        self.run_phase(Phase::RequestHeaders, tx).await;
        if let Some(outcome) = &self.outcome {
            return Step::Done(outcome.clone());
        }
        if tx.request().has_body
            && let Some(max_bytes) = self.site.policy.body_max_bytes()
            && self.wants(Phase::RequestBody)
        {
            // Spec 3.6: the deadline measures engine time, not the client's
            // upload; it is paused until the body arrives.
            self.paused = Some(Instant::now());
            return Step::NeedBody { max_bytes };
        }
        Step::Done(self.end().clone())
    }

    /// Sets the body on `tx` and runs phase `request_body`. Returns the
    /// outcome; the pipeline has ended.
    ///
    /// The deadline is paused from [`Step::NeedBody`] until this call, so
    /// the engines get the budget that was left when the body was asked
    /// for. Bound the wait for each body frame with [`BODY_WAIT`] and call
    /// [`expire`](Self::expire) instead when it passes.
    ///
    /// Needs a tokio runtime with the time driver enabled.
    pub async fn request_body(
        &mut self,
        tx: &mut Transaction,
        body: Bytes,
        state: BodyState,
    ) -> Outcome {
        self.resume_deadline();
        if self.outcome.is_none() {
            tx.set_body(body, state);
            self.run_phase(Phase::RequestBody, tx).await;
        }
        self.end().clone()
    }

    /// Ends the pipeline because the deadline passed outside an engine call,
    /// for example while the daemon waited for the body: the fail mode
    /// applies with reason `deadline`. Returns the outcome; does nothing if
    /// the pipeline had already ended.
    pub fn expire(&mut self) -> Outcome {
        self.paused = None;
        self.settle_interrupted();
        if self.outcome.is_none() {
            self.fail(FailureReason::Deadline);
        }
        self.end().clone()
    }

    /// Hands over the report and the observer. Ends the pipeline first if it
    /// has not ended (as if no further phase ran).
    pub fn finish(mut self) -> (Report, Observer) {
        let outcome = self.end().clone();
        let site = self.site;
        let observe: Vec<(usize, EntryState)> = self
            .entries
            .into_iter()
            .enumerate()
            .filter(|(i, s)| {
                let e = &site.policy.entries[*i];
                e.mode != Mode::Off && e.phases.contains(Phase::Log) && !s.skipped
            })
            .collect();
        let report = Report {
            site: Arc::clone(&site.name),
            revision: self.revision,
            outcome: outcome.clone(),
            records: self.records,
            would_block: self.would_block,
            duration: self.received.elapsed(),
            foreign_reasons: self.foreign_reasons,
        };
        let observer = Observer {
            site,
            deadline: self.deadline,
            outcome,
            entries: observe,
        };
        (report, observer)
    }

    /// Whether an entry that is still active declared `phase`.
    fn wants(&self, phase: Phase) -> bool {
        self.site
            .policy
            .entries
            .iter()
            .zip(&self.entries)
            .any(|(e, s)| e.mode != Mode::Off && !s.skipped && e.phases.contains(phase))
    }

    /// Ends the pipeline if it has not ended: an enforced verdict was
    /// already stored; otherwise the fail mode applies if an engine failed,
    /// and the request is allowed if none did (spec 3.5 rule 3).
    fn end(&mut self) -> &Outcome {
        self.settle_interrupted();
        let failure = self.failure;
        let fail_mode = self.site.fail_mode;
        self.outcome.get_or_insert_with(|| match failure {
            None => Outcome::new(Action::Allow, None, None, None),
            Some(reason) => fail_outcome(fail_mode, reason),
        })
    }

    /// Ends the pipeline at once with the fail mode.
    fn fail(&mut self, reason: FailureReason) {
        self.failure.get_or_insert(reason);
        self.outcome = Some(fail_outcome(self.site.fail_mode, reason));
    }

    fn note_failure(&mut self, reason: FailureReason) {
        self.failure.get_or_insert(reason);
    }

    /// Ends an interrupted run (see [`Run`]): records the engine whose call
    /// was dropped and applies the fail mode.
    fn settle_interrupted(&mut self) {
        let Some((i, phase, start)) = self.current.take() else {
            return;
        };
        if self.outcome.is_some() {
            return;
        }
        let now = Instant::now();
        let reason = if now >= self.deadline {
            FailureReason::Deadline
        } else {
            FailureReason::EngineError
        };
        let entry = &self.site.policy.entries[i];
        self.records.push(EngineRecord {
            config: Arc::clone(&entry.config),
            engine: entry.kind,
            mode: entry.mode,
            phase,
            duration: now.saturating_duration_since(start),
            decision: None,
            failure: Some(reason),
        });
        self.fail(reason);
    }

    async fn run_phase(&mut self, phase: Phase, tx: &Transaction) {
        self.settle_interrupted();
        if self.outcome.is_some() {
            return;
        }
        let site = Arc::clone(&self.site);
        self.apply_field_skips(&site, tx);
        for (i, entry) in site.policy.entries.iter().enumerate() {
            if entry.mode == Mode::Off || !entry.phases.contains(phase) || self.entries[i].skipped {
                continue;
            }
            let mut record = EngineRecord {
                config: Arc::clone(&entry.config),
                engine: entry.kind,
                mode: entry.mode,
                phase,
                duration: Duration::ZERO,
                decision: None,
                failure: None,
            };
            let start = Instant::now();
            if start >= self.deadline {
                record.failure = Some(FailureReason::Deadline);
                self.records.push(record);
                self.fail(FailureReason::Deadline);
                return;
            }
            let result = match guard::call(|| entry.engine.health()) {
                Ok(Health::Failed { .. }) | Err(guard::Panicked) => Err(engine_error()),
                Ok(_) => {
                    self.current = Some((i, phase, start));
                    let result = self.inspect(i, entry, phase, tx).await;
                    self.current = None;
                    result
                }
            };
            let end = Instant::now();
            record.duration = end.saturating_duration_since(start);
            match result {
                Err(err) => {
                    let reason = err.failure_reason();
                    record.failure = Some(reason);
                    self.records.push(record);
                    if reason == FailureReason::Deadline || end >= self.deadline {
                        self.fail(FailureReason::Deadline);
                        return;
                    }
                    self.note_failure(reason);
                }
                // An answer that came after the deadline (an engine that did
                // not yield) is dropped: the deadline wins, whatever the
                // verdict, and the record keeps `decision == null` iff
                // `failure_reason != null` (C3 `EngineDecision`).
                Ok(_) if end >= self.deadline => {
                    record.failure = Some(FailureReason::Deadline);
                    self.records.push(record);
                    self.fail(FailureReason::Deadline);
                    return;
                }
                Ok(decision) => {
                    if decision.reason.engine() != entry.kind {
                        self.foreign_reasons += 1;
                        debug_assert!(
                            false,
                            "engine config {} of kind {} returned reason {}",
                            entry.config,
                            entry.kind,
                            decision.reason.as_str()
                        );
                    }
                    let verdict = decision.verdict;
                    record.decision = Some(decision);
                    self.records.push(record);
                    match (entry.mode, verdict) {
                        (Mode::Block, Verdict::Block) => {
                            self.outcome = Some(Outcome::new(
                                Action::Block,
                                Some(site.policy.block_status),
                                Some(Arc::clone(&entry.config)),
                                None,
                            ));
                            return;
                        }
                        (Mode::Block, Verdict::Allow) => {
                            self.outcome = Some(Outcome::new(
                                Action::Allow,
                                None,
                                Some(Arc::clone(&entry.config)),
                                None,
                            ));
                            return;
                        }
                        (Mode::Detect, Verdict::Block) => self.would_block = true,
                        _ => {}
                    }
                }
            }
        }
    }

    /// Calls one engine's `inspect`, bounded by the deadline, with panics
    /// caught. Keeps the engine's scratch state for the next call, unless
    /// the engine panicked: its scratch may be half-written, so it is
    /// dropped.
    async fn inspect(
        &mut self,
        i: usize,
        entry: &EngineEntry,
        phase: Phase,
        tx: &Transaction,
    ) -> Result<Decision, EngineError> {
        let state = &mut self.entries[i];
        let mut cx = EngineCx::with_scratch(self.deadline, &state.excluded, state.scratch.take());
        let cx_ref = &mut cx;
        let mut panicked = false;
        let result = match guard::call(move || entry.engine.inspect(phase, tx, cx_ref)) {
            Err(guard::Panicked) => {
                panicked = true;
                Err(engine_error())
            }
            Ok(fut) => {
                let deadline = tokio::time::Instant::from_std(self.deadline);
                match tokio::time::timeout_at(deadline, guard::CatchUnwind::new(fut)).await {
                    Err(_elapsed) => Err(EngineError::new(
                        EngineErrorKind::Deadline,
                        "deadline passed",
                    )),
                    Ok(Err(guard::Panicked)) => {
                        panicked = true;
                        Err(engine_error())
                    }
                    Ok(Ok(result)) => result,
                }
            }
        };
        let scratch = cx.into_scratch();
        self.entries[i].scratch = if panicked { None } else { scratch };
        result
    }

    /// Marks entries skipped by matched `skip_engine` exceptions whose field
    /// is in the current view.
    fn apply_field_skips(&mut self, site: &Site, tx: &Transaction) {
        if self.field_skips.is_empty() {
            return;
        }
        let fields = tx.parsed().fields();
        for &x in &self.field_skips {
            let se = &site.exceptions[x];
            let Some(field) = &se.exception.matcher().field else {
                continue;
            };
            if fields.iter().any(|f| field.matches(f)) {
                se.entries
                    .iter()
                    .for_each(|&e| self.entries[e].skipped = true);
            }
        }
    }
}

fn engine_error() -> EngineError {
    EngineError::new(EngineErrorKind::Internal, "engine panicked or is failed")
}

fn fail_outcome(fail_mode: FailMode, reason: FailureReason) -> Outcome {
    match fail_mode {
        FailMode::Open => Outcome::new(Action::FailOpen, None, None, Some(reason)),
        FailMode::Closed => Outcome::new(
            Action::FailClosed,
            Some(FAIL_CLOSED_STATUS),
            None,
            Some(reason),
        ),
    }
}

/// What the pipeline did with one transaction, for its event (spec 6.7) and
/// metrics (spec 6.8).
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// The site that handled it (after the `default` fallback).
    pub site: Arc<str>,
    /// The configuration revision that handled it (spec 6.5, C3
    /// `EventListItem.revision`).
    pub revision: u64,
    /// The final outcome.
    pub outcome: Outcome,
    /// One record per engine entry and phase that ran, or was due and could
    /// not run (deadline passed, `failed` health, interrupted), in order.
    pub records: Vec<EngineRecord>,
    /// Whether an engine in mode `detect` returned `block` (event flag
    /// `would_block`).
    pub would_block: bool,
    /// Time from receipt of the headers to the end of the pipeline.
    pub duration: Duration,
    /// Decisions whose reason did not start with the engine's kind
    /// (contract C1). The daemon adds them to a counter.
    pub foreign_reasons: u32,
}

impl Report {
    /// Whether any record holds a detection (contract C1,
    /// [`Decision::is_detection`]).
    pub fn has_detection(&self) -> bool {
        self.records
            .iter()
            .any(|r| r.decision.as_ref().is_some_and(Decision::is_detection))
    }
}

/// Runs phase `log` for a finished transaction, off the request path.
///
/// Holds every entry not in mode `off` that declared `log` and was not
/// skipped by a `skip_engine` exception, also when its `inspect` failed or
/// never ran (contract C1), with the scratch state of its earlier calls.
pub struct Observer {
    site: Arc<Site>,
    deadline: Instant,
    outcome: Outcome,
    entries: Vec<(usize, EntryState)>,
}

impl fmt::Debug for Observer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Observer")
            .field("site", &self.site.name)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Observer {
    /// Whether no engine wants `observe`, so there is nothing to spawn.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Calls `observe` on each entry in policy order. Run it on a runtime
    /// or thread pool separate from the request path: engines may block
    /// here. Returns the configs whose `observe` panicked; the panic goes
    /// no further.
    pub async fn run(self, tx: &Transaction) -> Vec<Arc<str>> {
        let mut panicked = Vec::new();
        for (i, state) in self.entries {
            let entry = &self.site.policy.entries[i];
            let mut cx = EngineCx::with_scratch(self.deadline, &state.excluded, state.scratch);
            let (outcome, cx_ref) = (&self.outcome, &mut cx);
            let ok = match guard::call(move || entry.engine.observe(tx, outcome, cx_ref)) {
                Ok(fut) => guard::CatchUnwind::new(fut).await.is_ok(),
                Err(guard::Panicked) => false,
            };
            if !ok {
                panicked.push(Arc::clone(&entry.config));
            }
        }
        panicked
    }
}

#[cfg(test)]
mod tests;
