//! Counters of the request path and the per-site series of contract C8.
//!
//! Daemon-wide counters are relaxed atomics, exported by the API
//! (`api.rs`). Series labelled by site and engine entry live in the metrics
//! registry. Their handles are created when a configuration is activated
//! ([`Stats::activate`], called by the manager before the new `Sites` are
//! published), so every Site has its series at zero from the start and the
//! request path only reads them: one `ArcSwap` load and one hash lookup by
//! `Site` pointer, no lock and no registration.
//!
//! The table keeps the entry of a Site instance while the instance exists
//! (transactions still running on an older revision). A rebuilt Site
//! registers the same labels while the old instance still holds them, so
//! the registry hands back the same series and counters continue across
//! revisions. A removed Site's entry is dropped at the next activation or
//! scrape after its last transaction, and its series disappear (C8 "Series
//! of removed resources").

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;

use crate::site_notices::SiteNotices;
use shrike_api::metrics::{CounterSeries, DURATION_BUCKETS, HistogramSeries, Registry};
use shrike_core::pipeline::{Report, Site};
use shrike_core::{Action, FailureReason, Phase, Verdict};

/// The daemon's counters and gauges. Verdicts and failures by site are
/// series in the registry only; read them with [`Stats::requests`] and
/// [`Stats::failures`].
#[derive(Debug)]
pub struct Stats {
    /// Streams refused with `OVERLOADED` at the stream limit, before any
    /// site is known (`shrike_streams_overloaded_total`).
    pub streams_overloaded: AtomicU64,
    /// Requests for a site name with no Site and no `default` Site
    /// (spec 6.3 rule 4): allowed, counted here and not in
    /// `shrike_requests_total`.
    pub unknown_site: AtomicU64,
    /// Open connector connections on the Unix socket.
    pub unix_connections: AtomicI64,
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
    /// Log lines for site names without a Site of their own; reset at
    /// every activation.
    pub(crate) site_notices: SiteNotices,
    registry: Arc<Registry>,
    sites: ArcSwap<SiteTable>,
    /// Serialises writers of `sites` (activation, scrape, a miss).
    sites_write: Mutex<()>,
}

impl Default for Stats {
    fn default() -> Self {
        Stats::new(Arc::new(Registry::new()))
    }
}

/// Site instances by pointer. The `Weak` keeps the allocation, so a key
/// cannot be reused by another Site while its entry exists.
type SiteTable = HashMap<usize, SiteEntry, BuildHasherDefault<PtrHasher>>;

/// Hashes a pointer with one multiplication: the keys are addresses, not
/// attacker-chosen, so SipHash buys nothing here.
#[derive(Default)]
struct PtrHasher(u64);

impl Hasher for PtrHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*b);
        }
    }
    fn write_usize(&mut self, n: usize) {
        // Fold the high half down: aligned addresses have zero low bits.
        let h = (n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = h ^ (h >> 32);
    }
}

#[derive(Debug, Clone)]
struct SiteEntry {
    site: Weak<Site>,
    series: Arc<SiteSeries>,
}

fn key(site: &Site) -> usize {
    std::ptr::from_ref(site) as usize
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
            streams_overloaded: AtomicU64::new(0),
            unknown_site: AtomicU64::new(0),
            unix_connections: AtomicI64::new(0),
            tcp_connections: AtomicI64::new(0),
            streams_in_flight: AtomicI64::new(0),
            protocol_errors: AtomicU64::new(0),
            aborted: AtomicU64::new(0),
            log_phase_dropped: AtomicU64::new(0),
            foreign_reasons: AtomicU64::new(0),
            site_notices: SiteNotices::default(),
            registry,
            sites: ArcSwap::from_pointee(SiteTable::default()),
            sites_write: Mutex::new(()),
        }
    }

    /// The registry the labelled series are in.
    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// Open connector connections, both listeners.
    pub fn connections(&self) -> i64 {
        self.unix_connections.load(Ordering::Relaxed) + self.tcp_connections.load(Ordering::Relaxed)
    }

    /// The counter of open connections on `listener` (`unix` or `tcp`).
    pub(crate) fn connections_of(&self, listener: &str) -> &AtomicI64 {
        if listener == "tcp" {
            &self.tcp_connections
        } else {
            &self.unix_connections
        }
    }

    /// Creates the series of `sites`, which are about to become active.
    /// Called by the manager before it publishes them, off the request
    /// path. Entries of instances that are gone are dropped. The site
    /// notices start over, so a name is logged again under the new
    /// configuration.
    pub fn activate(&self, sites: &[Arc<Site>]) {
        self.site_notices.reset();
        let _w = self.sites_write.lock().unwrap_or_else(|e| e.into_inner());
        let mut table: SiteTable = self
            .sites
            .load()
            .iter()
            .filter(|(_, e)| e.site.strong_count() > 0)
            .map(|(k, e)| (*k, e.clone()))
            .collect();
        // Stored before registering, so that the series of instances that
        // are gone are released first: only Sites still alive (the ones
        // being replaced) pass their counters on.
        self.sites.store(Arc::new(table.clone()));
        for site in sites {
            table.entry(key(site)).or_insert_with(|| SiteEntry {
                site: Arc::downgrade(site),
                series: Arc::new(SiteSeries::new(&self.registry, site)),
            });
        }
        self.sites.store(Arc::new(table));
    }

    /// Drops the entries of Site instances that are gone, so that a removed
    /// Site's series leave `/metrics`. Called before each scrape.
    pub fn prune(&self) {
        if self
            .sites
            .load()
            .values()
            .all(|e| e.site.strong_count() > 0)
        {
            return;
        }
        let _w = self.sites_write.lock().unwrap_or_else(|e| e.into_inner());
        let table: SiteTable = self
            .sites
            .load()
            .iter()
            .filter(|(_, e)| e.site.strong_count() > 0)
            .map(|(k, e)| (*k, e.clone()))
            .collect();
        self.sites.store(Arc::new(table));
    }

    /// The series of a Site that was not activated through
    /// [`Stats::activate`] (none in the daemon), created under the writer
    /// lock.
    #[cold]
    fn series_slow(&self, site: &Arc<Site>) -> Arc<SiteSeries> {
        self.activate(std::slice::from_ref(site));
        self.sites
            .load()
            .get(&key(site))
            .map(|e| Arc::clone(&e.series))
            .unwrap_or_else(|| Arc::new(SiteSeries::new(&self.registry, site)))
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
        // Borrowed from the table through the ArcSwap guard: no reference
        // count changes on the shared entry.
        let table = self.sites.load();
        let slow;
        let s: &SiteSeries = match table.get(&key(site)) {
            Some(e) => &e.series,
            None => {
                slow = self.series_slow(site);
                &slow
            }
        };
        s.requests[action].inc();
        if let Some(f) = outcome.failure {
            s.failures[reason_index(f)].inc();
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

    /// `shrike_requests_total` with `action` (`allow`, `block`,
    /// `fail_open`, `fail_closed`), summed over the Sites that exist.
    pub fn requests(&self, action: &str) -> u64 {
        let Some(i) = ACTIONS.iter().position(|a| *a == action) else {
            return 0;
        };
        self.sum(|s| s.requests[i].get())
    }

    /// `shrike_failures_total` with `reason` (`deadline`, `engine_error`,
    /// `overloaded`), summed over the Sites that exist.
    pub fn failures(&self, reason: &str) -> u64 {
        let Some(i) = REASONS.iter().position(|r| *r == reason) else {
            return 0;
        };
        self.sum(|s| s.failures[i].get())
    }

    /// Sums over distinct series: instances of one Site share them.
    fn sum(&self, value: impl Fn(&SiteSeries) -> u64) -> u64 {
        let table = self.sites.load();
        let mut seen = std::collections::HashSet::new();
        table
            .values()
            .filter(|e| seen.insert(Arc::as_ptr(&e.series.requests[0])))
            .map(|e| value(&e.series))
            .sum()
    }
}

/// Cost of [`Stats::record`] (review of W6). Run with
/// `cargo test -p shriked --release --lib stats::bench -- --ignored --nocapture`.
#[cfg(test)]
mod bench {
    use std::time::Instant;

    use shrike_core::pipeline::EngineRecord;
    use shrike_core::{Mode, Outcome};

    use super::*;
    use crate::manager::ConfigManager;

    fn setup(sites: usize) -> (Arc<Stats>, ConfigManager, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("shriked-bench-{}-{sites}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("resources")).unwrap();
        let mut y = String::from(
            "kind: EngineConfig\nname: e\nengine: noop\nspec: {}\n---\nkind: Policy\nname: p\nengines:\n  - {config: e, mode: detect}\n",
        );
        for i in 0..sites {
            y.push_str(&format!("---\nkind: Site\nname: s{i}\npolicy: p\n"));
        }
        std::fs::write(dir.join("resources/r.yaml"), y).unwrap();
        let stats = Arc::new(Stats::default());
        let engines = crate::registry::Registry::builtin().with_stats(Arc::clone(&stats));
        let m = ConfigManager::open(
            &dir.join("state"),
            &dir.join("resources"),
            engines,
            Vec::new(),
        )
        .unwrap();
        (stats, m, dir)
    }

    fn report(site: &Site) -> Report {
        Report {
            site: Arc::clone(site.name()),
            revision: 1,
            outcome: Outcome::new(Action::Allow, None, None, None),
            records: vec![EngineRecord {
                config: "e".into(),
                engine: "noop",
                mode: Mode::Detect,
                phase: Phase::RequestHeaders,
                duration: Duration::from_micros(3),
                decision: None,
                failure: None,
            }],
            would_block: false,
            duration: Duration::from_micros(40),
            foreign_reasons: 0,
        }
    }

    /// Nanoseconds per call.
    fn run(stats: &Stats, site: &Arc<Site>, report: &Report, n: u64) -> f64 {
        stats.record(site, report, Duration::ZERO);
        let t = Instant::now();
        for _ in 0..n {
            stats.record(site, report, Duration::ZERO);
        }
        t.elapsed().as_nanos() as f64 / n as f64
    }

    #[test]
    #[ignore = "benchmark; run in release mode"]
    fn record_cost() {
        const N: u64 = 2_000_000;
        for sites in [1usize, 200] {
            let (stats, m, dir) = setup(sites);
            let active = m.active().load_full();
            let site = Arc::clone(active.resolve(&format!("s{}", sites - 1)).unwrap());
            let r = report(&site);
            println!(
                "record, {sites} site(s), 1 thread: {:.1} ns",
                run(&stats, &site, &r, N)
            );
            let per = std::thread::scope(|s| {
                let hs: Vec<_> = (0..4)
                    .map(|_| s.spawn(|| run(&stats, &site, &r, N / 4)))
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).sum::<f64>() / 4.0
            });
            println!("record, {sites} site(s), 4 threads: {per:.1} ns per call per thread");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
