//! Counters of the request path and the per-site series of contract C8.
//!
//! Daemon-wide counters are relaxed atomics, read by the tests and exported
//! by the API (`api.rs`). Series labelled by site and engine entry live in
//! the metrics registry; their handles are owned by the [`Stats`] cache
//! entry of the `Site` instance (one per Site and revision) that uses them.
//! Updates take no lock: the cache is read through an `ArcSwap`, and only a
//! Site instance's first transaction writes to it.
//!
//! When an activation rebuilds a Site that still exists, the entry of the
//! old instance is kept until the new instance's first transaction takes
//! over its series, so counters continue across revisions. When a Site is
//! removed, its entry is dropped at the next scrape after its last
//! transaction, and its series disappear (C8 "Series of removed
//! resources").

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use shrike_api::metrics::{CounterSeries, DURATION_BUCKETS, HistogramSeries, Registry};
use shrike_core::pipeline::{Report, Site, Sites};
use shrike_core::{Action, FailureReason, Phase, Verdict};

/// The daemon's counters and gauges.
#[derive(Debug)]
pub struct Stats {
    /// Verdicts with action `allow` for a configured site
    /// (`shrike_requests_total{action="allow"}`, all sites).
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
    /// Fail modes applied with reason `overloaded`.
    pub failures_overloaded: AtomicU64,
    /// Streams refused with `OVERLOADED` at the stream limit, before any
    /// site is known (`shrike_streams_overloaded_total`).
    pub streams_overloaded: AtomicU64,
    /// Requests for a site name with no Site and no `default` Site
    /// (spec 6.3 rule 4): allowed, counted here and not in the verdicts
    /// above.
    pub unknown_site: AtomicU64,
    /// Open connector connections, both listeners.
    pub connections: AtomicI64,
    /// Open connector connections on the TCP listener.
    pub tcp_connections: AtomicI64,
    /// Streams waiting for a verdict (`streams_in_flight`).
    pub streams_in_flight: AtomicI64,
    /// Connections closed for a malformed frame or a session error.
    pub protocol_errors: AtomicU64,
    /// Streams the connector aborted.
    pub aborted: AtomicU64,
    /// Transactions whose `log` phase was skipped because its queue was
    /// full (`shrike_log_phase_dropped_total`).
    pub log_phase_dropped: AtomicU64,
    /// Decisions whose reason did not start with the engine kind (C1).
    pub foreign_reasons: AtomicU64,
    registry: Arc<Registry>,
    sites: ArcSwap<Vec<SiteEntry>>,
    sites_write: Mutex<()>,
}

impl Default for Stats {
    fn default() -> Self {
        Stats::new(Arc::new(Registry::new()))
    }
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// The series of one Site instance.
#[derive(Debug, Clone)]
struct SiteEntry {
    name: Arc<str>,
    site: Weak<Site>,
    series: Arc<SiteSeries>,
}

#[derive(Debug)]
struct SiteSeries {
    /// By action: allow, block, fail_open, fail_closed.
    requests: [Arc<CounterSeries>; 4],
    /// By reason: deadline, engine_error, overloaded.
    failures: [Arc<CounterSeries>; 3],
    duration: Arc<HistogramSeries>,
    /// By policy entry, in policy order.
    entries: Vec<EntrySeries>,
}

#[derive(Debug)]
struct EntrySeries {
    config: Arc<str>,
    /// By verdict: pass, block, allow.
    decisions: [Arc<CounterSeries>; 3],
    /// By reason: deadline, engine_error, overloaded.
    errors: [Arc<CounterSeries>; 3],
    /// By phase: request_headers, request_body; only the phases the
    /// instance declared.
    inspect: [Option<Arc<HistogramSeries>>; 2],
}

const ACTIONS: [&str; 4] = ["allow", "block", "fail_open", "fail_closed"];
const REASONS: [&str; 3] = ["deadline", "engine_error", "overloaded"];
const VERDICTS: [&str; 3] = ["pass", "block", "allow"];

fn reason_index(r: FailureReason) -> usize {
    match r {
        FailureReason::Deadline => 0,
        FailureReason::Overloaded => 2,
        _ => 1,
    }
}

/// Help texts, one per family (C8).
pub(crate) mod help {
    pub const REQUESTS: &str = "Verdicts sent, by site and final action.";
    pub const FAILURES: &str = "Transactions that got the fail mode, by site and failure reason.";
    pub const DURATION: &str =
        "Time from receipt of the headers to the verdict, the body wait excluded.";
    pub const DECISIONS: &str = "Decisions returned, per engine entry.";
    pub const ERRORS: &str = "Engine calls that produced no decision, per engine entry.";
    pub const INSPECT: &str = "Time of one inspect call.";
}

impl SiteSeries {
    fn new(registry: &Registry, site: &Site) -> Self {
        let name: &str = site.name();
        // Names and help texts are fixed here, so registration cannot fail;
        // a failure would be a bug, and a detached series keeps the request
        // path working.
        let counter = |metric: &str, help: &str, labels: &[(&str, &str)]| {
            registry.counter(metric, help, labels).unwrap_or_else(|e| {
                tracing::error!(error = %e, "metric registration failed");
                Arc::new(CounterSeries::default())
            })
        };
        let histogram = |metric: &str, help: &str, labels: &[(&str, &str)]| {
            registry
                .histogram(metric, help, labels, &DURATION_BUCKETS)
                .unwrap_or_else(|e| {
                    tracing::error!(error = %e, "metric registration failed");
                    Arc::new(HistogramSeries::new(&DURATION_BUCKETS))
                })
        };
        let requests = ACTIONS.map(|a| {
            counter(
                "shrike_requests_total",
                help::REQUESTS,
                &[("site", name), ("action", a)],
            )
        });
        let failures = REASONS.map(|r| {
            counter(
                "shrike_failures_total",
                help::FAILURES,
                &[("site", name), ("reason", r)],
            )
        });
        let duration = histogram(
            "shrike_transaction_duration_seconds",
            help::DURATION,
            &[("site", name)],
        );
        let entries = site
            .policy()
            .entries()
            .iter()
            .filter(|e| e.mode() != shrike_core::Mode::Off)
            .map(|e| {
                let config: &str = e.config();
                let engine = e.kind();
                let mode = e.mode().as_str();
                EntrySeries {
                    config: Arc::clone(e.config()),
                    decisions: VERDICTS.map(|v| {
                        counter(
                            "shrike_engine_decisions_total",
                            help::DECISIONS,
                            &[
                                ("site", name),
                                ("engine", engine),
                                ("config", config),
                                ("mode", mode),
                                ("verdict", v),
                            ],
                        )
                    }),
                    errors: REASONS.map(|r| {
                        counter(
                            "shrike_engine_errors_total",
                            help::ERRORS,
                            &[
                                ("site", name),
                                ("engine", engine),
                                ("config", config),
                                ("reason", r),
                            ],
                        )
                    }),
                    inspect: [Phase::RequestHeaders, Phase::RequestBody].map(|p| {
                        e.phases().contains(p).then(|| {
                            histogram(
                                "shrike_engine_inspect_duration_seconds",
                                help::INSPECT,
                                &[
                                    ("engine", engine),
                                    ("config", config),
                                    ("phase", p.as_str()),
                                ],
                            )
                        })
                    }),
                }
            })
            .collect();
        SiteSeries {
            requests,
            failures,
            duration,
            entries,
        }
    }
}

impl Stats {
    /// Counters whose labelled series go to `registry`.
    pub fn new(registry: Arc<Registry>) -> Self {
        Stats {
            allow: AtomicU64::new(0),
            block: AtomicU64::new(0),
            fail_open: AtomicU64::new(0),
            fail_closed: AtomicU64::new(0),
            failures_deadline: AtomicU64::new(0),
            failures_engine_error: AtomicU64::new(0),
            failures_overloaded: AtomicU64::new(0),
            streams_overloaded: AtomicU64::new(0),
            unknown_site: AtomicU64::new(0),
            connections: AtomicI64::new(0),
            tcp_connections: AtomicI64::new(0),
            streams_in_flight: AtomicI64::new(0),
            protocol_errors: AtomicU64::new(0),
            aborted: AtomicU64::new(0),
            log_phase_dropped: AtomicU64::new(0),
            foreign_reasons: AtomicU64::new(0),
            registry,
            sites: ArcSwap::from_pointee(Vec::new()),
            sites_write: Mutex::new(()),
        }
    }

    /// The registry the labelled series are in.
    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// The series of `site`, created on its first transaction.
    fn series(&self, site: &Arc<Site>) -> Arc<SiteSeries> {
        let find = |list: &[SiteEntry]| {
            list.iter()
                .find(|e| std::ptr::eq(e.site.as_ptr(), Arc::as_ptr(site)))
                .map(|e| Arc::clone(&e.series))
        };
        if let Some(s) = find(&self.sites.load()) {
            return s;
        }
        let _w = self.sites_write.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.sites.load_full();
        if let Some(s) = find(&current) {
            return s;
        }
        // Registered while the entry of the instance it replaces still
        // holds the series, so they continue.
        let series = Arc::new(SiteSeries::new(&self.registry, site));
        let mut list: Vec<SiteEntry> = current
            .iter()
            .filter(|e| e.site.strong_count() > 0 || e.name != *site.name())
            .map(SiteEntry::clone)
            .collect();
        list.push(SiteEntry {
            name: Arc::clone(site.name()),
            site: Arc::downgrade(site),
            series: Arc::clone(&series),
        });
        self.sites.store(Arc::new(list));
        series
    }

    /// Drops the entries of Site instances that are gone and whose Site is
    /// not in the `active` configuration, so that a removed Site's series
    /// leave `/metrics`. Called before each scrape.
    pub fn prune(&self, active: &Sites) {
        let keep = |e: &SiteEntry| {
            e.site.strong_count() > 0
                || active.resolve(&e.name).is_some_and(|s| *s.name() == e.name)
        };
        if self.sites.load().iter().all(keep) {
            return;
        }
        let _w = self.sites_write.lock().unwrap_or_else(|e| e.into_inner());
        let list: Vec<SiteEntry> = self
            .sites
            .load()
            .iter()
            .filter(|e| keep(e))
            .map(SiteEntry::clone)
            .collect();
        self.sites.store(Arc::new(list));
    }

    /// Counts one finished transaction of `site`. `body_wait` is the time
    /// spent waiting for the request body, which the transaction duration
    /// excludes (spec 3.6).
    pub(crate) fn record(&self, site: &Arc<Site>, report: &Report, body_wait: Duration) {
        let outcome = &report.outcome;
        let action = match outcome.action {
            Action::Block => 1,
            Action::FailOpen => 2,
            Action::FailClosed => 3,
            _ => 0,
        };
        inc([&self.allow, &self.block, &self.fail_open, &self.fail_closed][action]);
        let s = self.series(site);
        s.requests[action].inc();
        if let Some(f) = outcome.failure {
            let i = reason_index(f);
            inc([
                &self.failures_deadline,
                &self.failures_engine_error,
                &self.failures_overloaded,
            ][i]);
            s.failures[i].inc();
        }
        s.duration
            .record(report.duration.saturating_sub(body_wait).as_secs_f64());
        for r in &report.records {
            let Some(e) = s.entries.iter().find(|e| e.config == r.config) else {
                continue;
            };
            match (&r.decision, r.failure) {
                (Some(d), _) => {
                    let v = match d.verdict {
                        Verdict::Pass => 0,
                        Verdict::Block => 1,
                        Verdict::Allow => 2,
                        _ => continue,
                    };
                    e.decisions[v].inc();
                }
                (None, Some(f)) => e.errors[reason_index(f)].inc(),
                (None, None) => {}
            }
            // An engine that was not called has a zero duration.
            if r.duration > Duration::ZERO || r.decision.is_some() {
                let p = match r.phase {
                    Phase::RequestHeaders => 0,
                    Phase::RequestBody => 1,
                    _ => continue,
                };
                if let Some(h) = &e.inspect[p] {
                    h.record(r.duration.as_secs_f64());
                }
            }
        }
        if report.foreign_reasons > 0 {
            self.foreign_reasons
                .fetch_add(u64::from(report.foreign_reasons), Ordering::Relaxed);
        }
    }

    /// Reads a counter.
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    /// Total verdicts sent for configured sites.
    pub fn verdicts(&self) -> u64 {
        [&self.allow, &self.block, &self.fail_open, &self.fail_closed]
            .iter()
            .map(|c| Self::get(c))
            .sum()
    }
}
