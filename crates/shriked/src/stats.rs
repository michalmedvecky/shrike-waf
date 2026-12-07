//! Counters of the request path, read by the tests and, from W6, exported
//! as the metrics of spec 6.8. Updates are relaxed atomics: no locks on the
//! request path.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use shrike_core::{Action, FailureReason};

/// The daemon's counters and gauges.
#[derive(Debug, Default)]
pub struct Stats {
    /// Verdicts with action `allow` (`requests_total{action="allow"}`).
    pub allow: AtomicU64,
    /// Verdicts with action `block`.
    pub block: AtomicU64,
    /// Verdicts with action `fail_open`.
    pub fail_open: AtomicU64,
    /// Verdicts with action `fail_closed`.
    pub fail_closed: AtomicU64,
    /// Fail modes applied because of the deadline (`failures_total`).
    pub failures_deadline: AtomicU64,
    /// Fail modes applied because an engine failed.
    pub failures_engine_error: AtomicU64,
    /// Streams answered `OVERLOADED`, and fail modes for `overloaded`.
    pub failures_overloaded: AtomicU64,
    /// Requests for a site name with no Site and no `default` Site
    /// (spec 6.3 rule 4): allowed and counted here.
    pub unknown_site: AtomicU64,
    /// Open connector connections (`connector_connections`).
    pub connections: AtomicI64,
    /// Streams waiting for a verdict (`streams_in_flight`).
    pub streams_in_flight: AtomicI64,
    /// Connections closed for a malformed frame or a session error.
    pub protocol_errors: AtomicU64,
    /// Streams the connector aborted.
    pub aborted: AtomicU64,
    /// `log` phases not run because their queue was full.
    pub observers_dropped: AtomicU64,
    /// Decisions whose reason did not start with the engine kind (C1).
    pub foreign_reasons: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

impl Stats {
    /// Counts one final verdict.
    pub(crate) fn count(&self, action: Action, failure: Option<FailureReason>) {
        match action {
            Action::Block => inc(&self.block),
            Action::FailOpen => inc(&self.fail_open),
            Action::FailClosed => inc(&self.fail_closed),
            _ => inc(&self.allow),
        }
        match failure {
            Some(FailureReason::Deadline) => inc(&self.failures_deadline),
            Some(FailureReason::Overloaded) => inc(&self.failures_overloaded),
            Some(_) => inc(&self.failures_engine_error),
            None => {}
        }
    }

    /// Reads a counter.
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    /// Total verdicts sent.
    pub fn verdicts(&self) -> u64 {
        [&self.allow, &self.block, &self.fail_open, &self.fail_closed]
            .iter()
            .map(|c| Self::get(c))
            .sum()
    }
}
