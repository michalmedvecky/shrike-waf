//! Combines run files into the added-latency report of spec 11.4.
//!
//! Runs are grouped by scenario, rate, body size, request set and variant
//! (`--variant`, such as the model bundle a P4 run used). A group's figure
//! is the median over its runs (repeats) of each run's percentile. Added
//! latency is the difference to the P1 group with the same rate, body size
//! and request set (P1 has no variant). A request set is identified by its
//! SHA-256, not its file name, so two different sets never pair.
//!
//! Every run file `X.json` needs `X.server.json` beside it: the counts of
//! the nginx access log (`scripts/bench server-counts`). A run is valid
//! only if nginx logged exactly the requests that were due, all with
//! status 200, without an alert in its error log, and, for P2 and P3, every
//! one allowed by the daemon with no reason (no fail-open, no daemon-side
//! failure), for P4 and P5 every one allowed by the daemon (the ML engine
//! runs in detect mode, so a reason may be logged; a deadline or another
//! failure shows as `fail_open`), or, for P1, none inspected. A gate passes
//! only if every run of its group and of its P1 baseline is valid and
//! error-free.
//!
//! For P4 and P5 the server file also carries the ML engine's counters over
//! the run (`ml`: fields prefiltered, cached and scored, requests and
//! windows scored, log-phase drops) and the bundle's digest. P5 is gated on
//! them: every request scored with all 32 windows, none from the cache, and
//! a request set with at least as many distinct requests as were sent. P4
//! reports them, and its gate requires the cached share to be the set's
//! own: each run one pass over the set (no line sent twice), or within 5
//! points of the share of a one-pass run of the same set and bundle.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

/// Longest time after the window a run may take to answer what was due in
/// it. Longer means the server fell behind the rate.
const MAX_DRAIN_S: f64 = 0.1;

/// One gated figure of spec 11.4.
struct Gate {
    scenario: &'static str,
    rate: u64,
    body_bytes: u64,
    /// Added median and 99th percentile limits, microseconds.
    latency_us: Option<(f64, f64)>,
    /// The gate needs a request set (`--requests`): P4 and P5.
    replay: bool,
    /// Largest peak resident memory of `shriked` in any run, KiB.
    memory_kib: Option<f64>,
    /// Every request scored with the full window budget, nothing from the
    /// cache, no request repeated (P5).
    full_windows: bool,
    /// The cached share must be the set's own (P4): every run one pass
    /// over the set, or within [`CACHED_SHARE_MARGIN`] of a one-pass run.
    own_cache_share: bool,
}

/// How far above the cached share of a one-pass run of the same set and
/// bundle a longer P4 run may be: past it, the replay's own repeats, not
/// the set, decide what the cache answers (dev-docs/bench.md).
const CACHED_SHARE_MARGIN: f64 = 0.05;

/// Spec 11.4: "at most 300 MB of resident memory in P4". The spec writes
/// MiB where it means MiB, so this is 300,000,000 bytes (286.1 MiB).
const MEMORY_LIMIT_KIB: f64 = 300_000_000.0 / 1024.0;

/// The default `max_windows` (spec 9.1): what P5 requests must each use.
const FULL_WINDOWS: u64 = 32;

/// The gates of spec 11.4 that the link benchmark answers.
const GATES: &[Gate] = &[
    Gate {
        scenario: "P2",
        rate: 20_000,
        body_bytes: 0,
        latency_us: Some((100.0, 500.0)),
        replay: false,
        memory_kib: None,
        full_windows: false,
        own_cache_share: false,
    },
    Gate {
        scenario: "P2",
        rate: 40_000,
        body_bytes: 0,
        latency_us: None,
        replay: false,
        memory_kib: None,
        full_windows: false,
        own_cache_share: false,
    },
    Gate {
        scenario: "P3",
        rate: 10_000,
        body_bytes: 4096,
        latency_us: Some((200.0, 1000.0)),
        replay: false,
        memory_kib: None,
        full_windows: false,
        own_cache_share: false,
    },
    // P4 replays a sample of the benign test set; the memory gate is
    // measured in P4 with the default model.
    Gate {
        scenario: "P4",
        rate: 5_000,
        body_bytes: 0,
        latency_us: Some((1000.0, 3000.0)),
        replay: true,
        memory_kib: Some(MEMORY_LIMIT_KIB),
        full_windows: false,
        own_cache_share: true,
    },
    // P5: every request needs the full 32 windows; the gate is no deadline
    // failure, which shows as fail-open in the access log (a valid run),
    // with every request really scored at 32 windows.
    Gate {
        scenario: "P5",
        rate: 500,
        body_bytes: 0,
        latency_us: None,
        replay: true,
        memory_kib: None,
        full_windows: true,
        own_cache_share: false,
    },
];

/// Group key: scenario, rate, body size, request set (its SHA-256, or its
/// file name in a run file without one; "" without a set), variant (""
/// without one).
type Key = (String, u64, u64, String, String);

#[derive(Default)]
struct Group {
    files: Vec<String>,
    p50: Vec<f64>,
    p99: Vec<f64>,
    p999: Vec<f64>,
    p9999: Vec<f64>,
    max: Vec<f64>,
    service_p50: Vec<f64>,
    drain_s: Vec<f64>,
    errors: u64,
    due: u64,
    fail_open: u64,
    /// Peak resident memory of `shriked` per run that recorded it, KiB.
    peak_rss_kib: Vec<f64>,
    /// The request set: file name, line count, distinct requests.
    set_file: String,
    set_count: u64,
    set_distinct: u64,
    /// Requests sent by the largest run, warm-up included.
    sent_max: u64,
    /// Bundle digests the runs' daemons ran.
    bundles: std::collections::BTreeSet<String>,
    /// ML engine counters summed over the runs that recorded them, and how
    /// many did.
    ml: MlCounts,
    ml_runs: usize,
    /// Runs whose ML counters break the P5 rule, one line per finding.
    windows_problems: Vec<String>,
    /// Per run: file, requests sent, lines of its set, and its cached share
    /// (None without ML counters). A run that sends no more requests than
    /// its set has lines sends no line twice: one pass. Requests the set
    /// itself repeats are its own mix.
    cache_runs: Vec<(String, u64, u64, Option<f64>)>,
    /// What makes runs of this group invalid, one line per finding.
    problems: Vec<String>,
}

/// The ML engine's counters over one run (`scripts/bench server-counts`).
#[derive(Default, Clone, Copy)]
struct MlCounts {
    prefiltered: u64,
    cached: u64,
    scored: u64,
    windows_requests: u64,
    windows_sum: u64,
    log_phase_dropped: u64,
}

impl MlCounts {
    fn read(v: &Value) -> Option<MlCounts> {
        let n = |k: &str| v[k].as_u64();
        Some(MlCounts {
            prefiltered: n("prefiltered")?,
            cached: n("cached")?,
            scored: n("scored")?,
            windows_requests: n("windows_requests")?,
            windows_sum: n("windows_sum")?,
            log_phase_dropped: n("log_phase_dropped")?,
        })
    }

    fn add(&mut self, o: &MlCounts) {
        self.prefiltered += o.prefiltered;
        self.cached += o.cached;
        self.scored += o.scored;
        self.windows_requests += o.windows_requests;
        self.windows_sum += o.windows_sum;
        self.log_phase_dropped += o.log_phase_dropped;
    }

    fn fields(&self) -> u64 {
        self.prefiltered + self.cached + self.scored
    }

    fn share(&self, n: u64) -> f64 {
        n as f64 / self.fields().max(1) as f64
    }

    /// What breaks P5 in a run that sent `sent` requests from a set of
    /// `distinct` distinct requests.
    fn full_windows_problems(&self, sent: u64, distinct: u64) -> Vec<String> {
        let mut p = Vec::new();
        if distinct < sent {
            p.push(format!(
                "{sent} requests sent from a set of {distinct} distinct requests: repeats can be answered from the cache"
            ));
        }
        if self.cached > 0 {
            p.push(format!(
                "{} fields answered from the score cache",
                self.cached
            ));
        }
        if self.log_phase_dropped > 0 {
            p.push(format!(
                "{} log-phase drops: windows per request undercounted",
                self.log_phase_dropped
            ));
        }
        if self.windows_requests != sent {
            p.push(format!(
                "{} of {sent} requests needed inference",
                self.windows_requests
            ));
        }
        if self.windows_sum != FULL_WINDOWS * self.windows_requests {
            p.push(format!(
                "{} windows over {} requests, not {FULL_WINDOWS} each",
                self.windows_sum, self.windows_requests
            ));
        }
        p
    }
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

fn largest(v: &[f64]) -> f64 {
    v.iter().copied().fold(f64::NEG_INFINITY, f64::max)
}

fn num(v: &Value, path: &[&str]) -> Result<f64, String> {
    let mut x = v;
    for p in path {
        x = &x[*p];
    }
    x.as_f64()
        .ok_or_else(|| format!("missing number {}", path.join(".")))
}

fn read_json(p: &Path) -> Result<Value, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))
}

fn server_file(run: &Path) -> PathBuf {
    let s = run.to_string_lossy();
    PathBuf::from(format!(
        "{}.server.json",
        s.strip_suffix(".json").unwrap_or(&s)
    ))
}

/// Problems with one run's access-log counts; empty when valid.
fn check_server(scenario: &str, due: u64, s: &Value) -> Vec<String> {
    let mut p = Vec::new();
    let lines = s["lines"].as_u64().unwrap_or(0);
    let only = |key: &str, value: &str| {
        s[key]
            .as_object()
            .is_some_and(|m| m.len() == 1 && m.get(value).and_then(Value::as_u64) == Some(lines))
    };
    if lines != due {
        p.push(format!("nginx logged {lines} requests, {due} were due"));
    }
    if !only("statuses", "200") {
        p.push(format!("statuses other than 200: {}", s["statuses"]));
    }
    if s["error_log_alerts"].as_u64() != Some(0) {
        p.push(format!("nginx error log alerts: {}", s["error_log_alerts"]));
    }
    if scenario == "P1" {
        if !only("actions", "-") {
            p.push(format!("requests inspected in P1: {}", s["actions"]));
        }
    } else if scenario == "P4" || scenario == "P5" {
        if !only("actions", "allow") {
            p.push(format!(
                "not every request allowed by the daemon: {}",
                s["actions"]
            ));
        }
    } else {
        if !only("actions", "allow") {
            p.push(format!(
                "not every request allowed by the daemon: {}",
                s["actions"]
            ));
        }
        if !only("reasons", "-") {
            p.push(format!("verdict reasons present: {}", s["reasons"]));
        }
    }
    p
}

/// Builds the report from run files. Returns the JSON and the Markdown.
pub fn build(
    runs: &[PathBuf],
    machines: &[(String, String)],
    reference_machine: bool,
) -> Result<(Value, String), String> {
    let mut groups: BTreeMap<Key, Group> = BTreeMap::new();
    for p in runs {
        let r = read_json(p)?;
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let f = |path: &[&str]| num(&r, path).map_err(|e| format!("{}: {e}", p.display()));
        let scenario = r["scenario"]
            .as_str()
            .ok_or_else(|| format!("{}: no scenario", p.display()))?
            .to_string();
        let rate = f(&["rate"])? as u64;
        let body = f(&["body_bytes"])? as u64;
        // Run files from before `drain_s` existed carry its parts.
        let drain = match r["drain_s"].as_f64() {
            Some(d) => d,
            None => (f(&["elapsed_s"])? - f(&["warmup_s"])? - f(&["duration_s"])?).max(0.0),
        };
        let total_due = f(&["total", "due"])? as u64;
        let total_errors = f(&["total", "errors"])? as u64;
        let set = &r["requests"];
        let set_file = set["file"].as_str().unwrap_or_default().to_string();
        let set_id = set["sha256"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| set_file.clone());
        let set_distinct = set["distinct"]
            .as_u64()
            .or(set["count"].as_u64())
            .unwrap_or(0);
        let variant = r["variant"].as_str().unwrap_or_default().to_string();
        let g = groups
            .entry((scenario.clone(), rate, body, set_id, variant))
            .or_default();
        g.set_file = set_file;
        g.set_count = set["count"].as_u64().unwrap_or(0);
        g.set_distinct = set_distinct;
        g.sent_max = g.sent_max.max(total_due);
        g.files.push(name.clone());
        g.p50.push(f(&["latency_us", "p50"])?);
        g.p99.push(f(&["latency_us", "p99"])?);
        g.p999.push(f(&["latency_us", "p99_9"])?);
        g.p9999.push(f(&["latency_us", "p99_99"])?);
        g.max.push(f(&["latency_us", "max"])?);
        g.service_p50.push(f(&["service_us", "p50"])?);
        g.drain_s.push(drain);
        g.errors += f(&["measured", "errors"])? as u64;
        g.due += f(&["measured", "due"])? as u64;
        if total_errors > 0 {
            g.problems
                .push(format!("{name}: {total_errors} errors (warm-up included)"));
        }
        let sp = server_file(p);
        if !sp.exists() {
            g.problems
                .push(format!("{name}: no access-log counts ({})", sp.display()));
            continue;
        }
        let s = read_json(&sp)?;
        g.fail_open += ["fail_open", "fail_closed"]
            .iter()
            .map(|k| s["actions"][k].as_u64().unwrap_or(0))
            .sum::<u64>();
        if let Some(kib) = s["shriked_peak_rss_kib"].as_f64() {
            g.peak_rss_kib.push(kib);
        }
        if let Some(b) = s["bundle"].as_str() {
            g.bundles.insert(b.to_string());
        }
        let counts = MlCounts::read(&s["ml"]);
        g.cache_runs.push((
            name.clone(),
            total_due,
            set["count"].as_u64().unwrap_or(0),
            counts.map(|m| m.share(m.cached)),
        ));
        match counts {
            Some(m) => {
                g.ml.add(&m);
                g.ml_runs += 1;
                for problem in m.full_windows_problems(total_due, set_distinct) {
                    g.windows_problems.push(format!("{name}: {problem}"));
                }
            }
            None => g
                .windows_problems
                .push(format!("{name}: no ML engine counters")),
        }
        for problem in check_server(&scenario, total_due, &s) {
            g.problems.push(format!("{name}: {problem}"));
        }
    }

    let mut out_groups = Vec::new();
    let mut md = String::new();
    let caveat = if reference_machine {
        "Measured on the reference machine of spec 11.4."
    } else {
        "**Not the reference machine of spec 11.4**: these figures are indicative, and a gate \
         that passes here is not a gate passed."
    };
    let _ = writeln!(md, "{caveat}\n");
    let _ = writeln!(
        md,
        "Latency in microseconds, from the time each request was due (open loop). \
         Each figure is the median over the runs of that row (max: the largest of any run); \
         added = row minus P1 at the same rate and body size. Drain: the longest time any \
         run took after its window to answer what was due in it. Log check: every request \
         logged by nginx with status 200 and no alert, and allowed by the daemon with no \
         reason (P2, P3), allowed by the daemon (P4, P5), or not inspected (P1). \
         A replayed request set is named by its file and the start of its SHA-256.\n"
    );
    let _ = writeln!(
        md,
        "| Scenario | Rate (rps) | Request | Runs | p50 | p99 | p99.9 | p99.99 | max | Added p50 | Added p99 | Errors | Fail-open | Drain (ms) | Log check |"
    );
    let _ = writeln!(
        md,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );
    let mut added_of = BTreeMap::new();
    for (key, g) in &groups {
        let (scenario, rate, body, requests, variant) = key;
        let base = (scenario != "P1")
            .then(|| {
                groups.get(&(
                    "P1".to_string(),
                    *rate,
                    *body,
                    requests.clone(),
                    String::new(),
                ))
            })
            .flatten();
        let added = base.map(|b| {
            (
                median(&g.p50) - median(&b.p50),
                median(&g.p99) - median(&b.p99),
            )
        });
        added_of.insert(key.clone(), (added, g, base));
        let request = if !requests.is_empty() {
            format!("replay {}", set_label(g, requests))
        } else if *body == 0 {
            "GET".to_string()
        } else {
            format!("POST {body} B")
        };
        let row = if variant.is_empty() {
            scenario.clone()
        } else {
            format!("{scenario} ({variant})")
        };
        let fmt = |x: f64| format!("{x:.0}");
        let (a50, a99) = match added {
            Some((a, b)) => (format!("{a:+.0}"), format!("{b:+.0}")),
            None => ("".into(), "".into()),
        };
        let _ = writeln!(
            md,
            "| {row} | {rate} | {request} | {} | {} | {} | {} | {} | {} | {a50} | {a99} | {} | {} | {:.1} | {} |",
            g.files.len(),
            fmt(median(&g.p50)),
            fmt(median(&g.p99)),
            fmt(median(&g.p999)),
            fmt(median(&g.p9999)),
            fmt(largest(&g.max)),
            g.errors,
            g.fail_open,
            largest(&g.drain_s) * 1000.0,
            if g.problems.is_empty() {
                "ok"
            } else {
                "**failed**"
            },
        );
        out_groups.push(json!({
            "scenario": scenario,
            "rate": rate,
            "body_bytes": body,
            "requests": (!requests.is_empty()).then(|| json!({
                "file": g.set_file,
                "sha256": requests,
                "count": g.set_count,
                "distinct": g.set_distinct,
                "sent_max": g.sent_max,
            })),
            "variant": variant,
            "bundles": g.bundles,
            "ml": (g.ml_runs > 0).then(|| json!({
                "runs": g.ml_runs,
                "prefiltered": g.ml.prefiltered,
                "cached": g.ml.cached,
                "scored": g.ml.scored,
                "cached_share": g.ml.share(g.ml.cached),
                "windows_requests": g.ml.windows_requests,
                "windows_sum": g.ml.windows_sum,
                "log_phase_dropped": g.ml.log_phase_dropped,
            })),
            "runs": g.files,
            "latency_us": {
                "p50": median(&g.p50),
                "p50_runs": g.p50,
                "p99": median(&g.p99),
                "p99_runs": g.p99,
                "p99_9": median(&g.p999),
                "p99_99": median(&g.p9999),
                "p99_99_runs": g.p9999,
                "max": largest(&g.max),
            },
            "service_us_p50": median(&g.service_p50),
            "added_us": added.map(|(a, b)| json!({"p50": a, "p99": b})),
            "due": g.due,
            "errors": g.errors,
            "fail_open": g.fail_open,
            "shriked_peak_rss_kib": g.peak_rss_kib,
            "drain_s_max": largest(&g.drain_s),
            "valid": g.problems.is_empty(),
            "problems": g.problems,
        }));
    }
    let ml_groups: Vec<_> = groups
        .iter()
        .filter(|((s, ..), _)| s == "P4" || s == "P5")
        .collect();
    if !ml_groups.is_empty() {
        let _ = writeln!(
            md,
            "\nML engine over the runs of each row (`shrike_ml_fields_total`, \
             `shrike_ml_windows_per_request`): the share of fields the prefilter cleared, the \
             score cache answered and the model scored, and windows per request that needed \
             inference. Sent: requests of the largest run, warm-up included; a set with fewer \
             distinct requests than that repeats some, and repeats can come from the cache.\n"
        );
        let _ = writeln!(
            md,
            "| Scenario | Request set | Distinct | Sent | Bundle | Prefiltered | Cached | Scored | Windows per request |"
        );
        let _ = writeln!(
            md,
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
        );
        for ((scenario, _, _, requests, variant), g) in ml_groups {
            let row = if variant.is_empty() {
                scenario.clone()
            } else {
                format!("{scenario} ({variant})")
            };
            let bundles: Vec<String> = g
                .bundles
                .iter()
                .map(|b| b.chars().take(19).collect())
                .collect();
            let pct = |n: u64| format!("{:.1}%", 100.0 * g.ml.share(n));
            let _ = writeln!(
                md,
                "| {row} | {} | {} | {} | {} | {} | {} | {} | {} |",
                set_label(g, requests),
                g.set_distinct,
                g.sent_max,
                bundles.join(", "),
                pct(g.ml.prefiltered),
                pct(g.ml.cached),
                pct(g.ml.scored),
                if g.ml.windows_requests == 0 {
                    "".to_string()
                } else {
                    format!(
                        "{:.1}",
                        g.ml.windows_sum as f64 / g.ml.windows_requests as f64
                    )
                },
            );
        }
    }
    let problems: Vec<&String> = groups.values().flat_map(|g| &g.problems).collect();
    if !problems.is_empty() {
        let _ = writeln!(md, "\nInvalid runs:\n");
        for p in &problems {
            let _ = writeln!(md, "- {p}");
        }
    }

    let mut gates = Vec::new();
    let _ = writeln!(md, "\n| Gate (spec 11.4) | Limit | Measured | Result |");
    let _ = writeln!(md, "| --- | --- | --- | --- |");
    for gate in GATES {
        let base_name = format!("{} at {} rps", gate.scenario, gate.rate);
        // A link gate has one group; a replay gate one per request set and
        // variant, so that paired runs (two model bundles) each get theirs.
        let matching: Vec<_> = added_of
            .iter()
            .filter(|((s, r, b, req, _), _)| {
                s == gate.scenario
                    && *r == gate.rate
                    && *b == gate.body_bytes
                    && req.is_empty() != gate.replay
            })
            .collect();
        if matching.is_empty() {
            let _ = writeln!(md, "| {base_name} | | not run | |");
            gates.push(json!({"gate": base_name, "result": "not run"}));
            continue;
        }
        for ((_, _, _, requests, variant), (added, g, base)) in matching {
            let set = set_label(g, requests);
            let name = match (requests.is_empty(), variant.is_empty()) {
                (true, _) => base_name.clone(),
                (false, true) => format!("{base_name}, {set}"),
                (false, false) => format!("{base_name}, {set}, {variant}"),
            };
            let mut checks: Vec<(String, String, String, bool)> = Vec::new();
            if let Some((l50, l99)) = gate.latency_us {
                match added {
                    Some((a50, a99)) => {
                        checks.push((
                            "added p50".into(),
                            format!("≤ {l50:.0} µs"),
                            format!("{a50:.0} µs"),
                            *a50 <= l50,
                        ));
                        checks.push((
                            "added p99".into(),
                            format!("≤ {l99:.0} µs"),
                            format!("{a99:.0} µs"),
                            *a99 <= l99,
                        ));
                    }
                    None => checks.push(("added latency".into(), "".into(), "no P1".into(), false)),
                }
            }
            checks.push((
                "errors".into(),
                "0".into(),
                g.errors.to_string(),
                g.errors == 0,
            ));
            checks.push((
                "every request through the daemon and allowed (access log)".into(),
                "all runs valid".into(),
                if g.problems.is_empty() {
                    format!("{} runs valid, fail-open {}", g.files.len(), g.fail_open)
                } else {
                    format!("{} problems", g.problems.len())
                },
                g.problems.is_empty(),
            ));
            checks.push((
                "P1 baseline valid".into(),
                "0 errors, all runs valid".into(),
                match base {
                    Some(b) => format!("{} errors, {} problems", b.errors, b.problems.len()),
                    None => "no P1".into(),
                },
                base.is_some_and(|b| b.errors == 0 && b.problems.is_empty()),
            ));
            let drain = largest(&g.drain_s);
            checks.push((
                "sustained: drain after the window".into(),
                format!("≤ {:.0} ms", MAX_DRAIN_S * 1000.0),
                format!(
                    "{:.1} ms (p99.99 {:.0} µs)",
                    drain * 1000.0,
                    largest(&g.p9999)
                ),
                drain <= MAX_DRAIN_S,
            ));
            if let Some(limit) = gate.memory_kib {
                let peak = largest(&g.peak_rss_kib);
                let recorded = g.peak_rss_kib.len() == g.files.len();
                checks.push((
                    "shriked peak resident memory".into(),
                    format!("≤ 300 MB ({:.1} MiB)", limit / 1024.0),
                    if recorded {
                        format!("{:.1} MiB", peak / 1024.0)
                    } else {
                        "not recorded in every run".into()
                    },
                    recorded && peak <= limit,
                ));
            }
            if gate.own_cache_share {
                // One-pass runs of this set and variant, at any rate.
                let one_pass: Vec<f64> = groups
                    .iter()
                    .filter(|((s, _, _, req, var), _)| {
                        s == gate.scenario && req == requests && var == variant
                    })
                    .flat_map(|(_, og)| &og.cache_runs)
                    .filter(|(_, sent, lines, _)| sent <= lines)
                    .filter_map(|(_, _, _, share)| *share)
                    .collect();
                let reference = (!one_pass.is_empty())
                    .then(|| one_pass.iter().sum::<f64>() / one_pass.len() as f64);
                let mut findings = Vec::new();
                for (file, sent, lines, share) in &g.cache_runs {
                    match (share, reference) {
                        _ if sent <= lines => {}
                        (None, _) => findings.push(format!("{file}: no ML engine counters")),
                        (Some(_), None) => findings.push(format!(
                            "{file}: {sent} requests from a set of {lines}, and no one-pass run of this set to compare its cached share with"
                        )),
                        (Some(sh), Some(r)) if *sh > r + CACHED_SHARE_MARGIN => findings.push(format!(
                            "{file}: cached {:.1}%, one pass {:.1}%",
                            100.0 * sh,
                            100.0 * r
                        )),
                        _ => {}
                    }
                }
                checks.push((
                    "cached share is the set's own".into(),
                    format!(
                        "one pass (sent ≤ set lines), or ≤ one-pass share + {:.0} points",
                        100.0 * CACHED_SHARE_MARGIN
                    ),
                    if findings.is_empty() {
                        match reference {
                            Some(r) => format!(
                                "cached {:.1}%, one pass {:.1}%",
                                100.0 * g.ml.share(g.ml.cached),
                                100.0 * r
                            ),
                            None => format!("cached {:.1}%", 100.0 * g.ml.share(g.ml.cached)),
                        }
                    } else {
                        findings.join("; ")
                    },
                    findings.is_empty(),
                ));
            }
            if gate.full_windows {
                checks.push((
                    format!(
                        "every request scored with {FULL_WINDOWS} windows, none from the cache, none repeated"
                    ),
                    "every run".into(),
                    if g.windows_problems.is_empty() {
                        format!(
                            "{} requests, {} windows, {} distinct in the set",
                            g.ml.windows_requests, g.ml.windows_sum, g.set_distinct
                        )
                    } else {
                        g.windows_problems.join("; ")
                    },
                    g.windows_problems.is_empty(),
                ));
            }
            let mut jchecks = Vec::new();
            for (what, limit, measured, pass) in &checks {
                let result = match (pass, reference_machine) {
                    (true, true) => "pass",
                    (false, true) => "fail",
                    (true, false) => "pass (indicative)",
                    (false, false) => "fail (indicative)",
                };
                let _ = writeln!(md, "| {name}: {what} | {limit} | {measured} | {result} |");
                jchecks.push(
                    json!({"check": what, "limit": limit, "measured": measured, "pass": pass}),
                );
            }
            gates.push(json!({
                "gate": name,
                "pass": checks.iter().all(|c| c.3),
                "checks": jchecks,
            }));
        }
    }
    if !machines.is_empty() {
        let _ = writeln!(md, "\n## Machines\n");
        for (name, text) in machines {
            let _ = writeln!(md, "### {name}\n\n```\n{}\n```\n", text.trim_end());
        }
    }
    let report = json!({
        "kind": "shrike-bench report",
        "version": env!("CARGO_PKG_VERSION"),
        "reference_machine": reference_machine,
        "machines": machines.iter().map(|(n, t)| json!({"name": n, "description": t})).collect::<Vec<_>>(),
        "groups": out_groups,
        "gates": gates,
    });
    Ok((report, md))
}

/// A request set as the report names it: its file and the first 12 hex
/// digits of its SHA-256 (the key, when the run file has one).
fn set_label(g: &Group, id: &str) -> String {
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("{} ({})", g.set_file, &id[..12])
    } else {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(tag: &str) -> Dir {
        let d =
            std::env::temp_dir().join(format!("shrike-bench-report-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    /// A clean run with its access-log counts; `action` is what the log
    /// shows for every request (`-` for P1).
    fn run(dir: &Path, name: &str, scenario: &str, rate: u64, body: u64, p50: f64) -> PathBuf {
        let action = if scenario == "P1" { "-" } else { "allow" };
        let due = rate * 12;
        let p = dir.join(format!("{name}.json"));
        let v = json!({
            "scenario": scenario, "rate": rate, "body_bytes": body,
            "warmup_s": 2.0, "duration_s": 10.0, "elapsed_s": 12.001,
            "latency_us": {"p50": p50, "p99": p50 * 3.0, "p99_9": p50 * 5.0,
                           "p99_99": p50 * 7.0, "max": p50 * 9.0},
            "service_us": {"p50": p50},
            "measured": {"errors": 0, "due": rate * 10},
            "total": {"errors": 0, "due": due},
        });
        std::fs::write(&p, v.to_string()).unwrap();
        server(
            dir,
            name,
            json!({
                "lines": due, "statuses": {"200": due}, "actions": {action: due},
                "reasons": {"-": due}, "error_log_alerts": 0,
            }),
        );
        p
    }

    fn server(dir: &Path, name: &str, v: Value) {
        std::fs::write(dir.join(format!("{name}.server.json")), v.to_string()).unwrap();
    }

    fn group<'a>(j: &'a Value, scenario: &str, rate: u64) -> &'a Value {
        j["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["scenario"] == scenario && g["rate"] == rate)
            .unwrap()
    }

    #[test]
    fn added_latency_and_gates() {
        let d = dir("ok");
        let runs = vec![
            run(&d.0, "p1-a", "P1", 20_000, 0, 200.0),
            run(&d.0, "p1-b", "P1", 20_000, 0, 220.0),
            run(&d.0, "p2-a", "P2", 20_000, 0, 260.0),
            run(&d.0, "p2-b", "P2", 20_000, 0, 280.0),
            run(&d.0, "p3", "P3", 10_000, 4096, 500.0),
        ];
        let (j, md) = build(&runs, &[("a".into(), "4 vCPU".into())], false).unwrap();
        let p2 = group(&j, "P2", 20_000);
        assert_eq!(p2["added_us"]["p50"], 60.0);
        assert_eq!(p2["added_us"]["p99"], 180.0);
        assert_eq!(p2["valid"], true);
        assert!((p2["drain_s_max"].as_f64().unwrap() - 0.001).abs() < 1e-9);
        let gates = j["gates"].as_array().unwrap();
        assert_eq!(gates[0]["pass"], true, "{}", gates[0]);
        assert_eq!(gates[1]["result"], "not run");
        // P3 has no P1 at its rate: no added latency, so it cannot pass.
        assert_eq!(gates[2]["pass"], false);
        assert!(md.contains("Not the reference machine"));
        assert!(md.contains("| P2 | 20000 | GET | 2 | 270 | 810 | 1350 | 1890 |"));
    }

    /// The module did not engage: nginx logged every P2 request as not
    /// inspected. P2 then looks exactly like P1; the gate must fail.
    #[test]
    fn a_p2_run_that_bypassed_the_daemon_fails() {
        let d = dir("bypass");
        let mut runs = vec![
            run(&d.0, "p1", "P1", 20_000, 0, 200.0),
            run(&d.0, "p2", "P2", 20_000, 0, 200.0),
        ];
        let due = 240_000;
        server(
            &d.0,
            "p2",
            json!({
                "lines": due, "statuses": {"200": due}, "actions": {"-": due},
                "reasons": {"-": due}, "error_log_alerts": 0,
            }),
        );
        let (j, md) = build(&runs, &[], false).unwrap();
        assert_eq!(group(&j, "P2", 20_000)["valid"], false);
        assert_eq!(j["gates"][0]["pass"], false);
        assert!(md.contains("not every request allowed by the daemon"));

        // A daemon reason, a missing log line, an alert: each fails it.
        for bad in [
            json!({"lines": due, "statuses": {"200": due}, "actions": {"allow": due},
                   "reasons": {"-": due - 1, "deadline": 1}, "error_log_alerts": 0}),
            json!({"lines": due - 1, "statuses": {"200": due - 1}, "actions": {"allow": due - 1},
                   "reasons": {"-": due - 1}, "error_log_alerts": 0}),
            json!({"lines": due, "statuses": {"200": due}, "actions": {"allow": due},
                   "reasons": {"-": due}, "error_log_alerts": 1}),
        ] {
            server(&d.0, "p2", bad);
            let (j, _) = build(&runs, &[], false).unwrap();
            assert_eq!(j["gates"][0]["pass"], false);
        }

        // No access-log counts at all.
        std::fs::remove_file(d.0.join("p2.server.json")).unwrap();
        let (j, md) = build(&runs, &[], false).unwrap();
        assert_eq!(j["gates"][0]["pass"], false);
        assert!(md.contains("no access-log counts"));

        // A P1 baseline with errors fails the gate it is the baseline for.
        runs[1] = run(&d.0, "p2", "P2", 20_000, 0, 200.0);
        let mut p1: Value =
            serde_json::from_str(&std::fs::read_to_string(&runs[0]).unwrap()).unwrap();
        p1["total"]["errors"] = json!(3);
        std::fs::write(&runs[0], p1.to_string()).unwrap();
        let (j, _) = build(&runs, &[], false).unwrap();
        assert_eq!(group(&j, "P1", 20_000)["valid"], false);
        assert_eq!(j["gates"][0]["pass"], false, "{}", j["gates"][0]);
    }

    /// A server that fell behind answers the backlog after the window.
    #[test]
    fn a_long_drain_fails_sustained() {
        let d = dir("drain");
        let runs = vec![
            run(&d.0, "p1", "P1", 40_000, 0, 200.0),
            run(&d.0, "p2", "P2", 40_000, 0, 300.0),
        ];
        let v = std::fs::read_to_string(&runs[1]).unwrap();
        std::fs::write(&runs[1], v.replace("12.001", "15.0")).unwrap();
        let (j, _) = build(&runs, &[], false).unwrap();
        let g = &j["gates"][1];
        assert_eq!(g["pass"], false);
        let sustained = g["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"].as_str().unwrap().starts_with("sustained"))
            .unwrap();
        assert_eq!(sustained["pass"], false);
    }

    const SET_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A clean replay run of the set `sha` (file `benign.jsonl`, `distinct`
    /// distinct requests) at `rate`, with `variant`. P4 and P5 log a
    /// detect-mode reason for a few requests, `shriked`'s peak memory, the
    /// bundle and the ML counters: `windows` per request, `cached` fields
    /// from the cache.
    #[allow(clippy::too_many_arguments)]
    fn replay_run(
        dir: &Path,
        name: &str,
        scenario: &str,
        rate: u64,
        sha: &str,
        distinct: u64,
        variant: &str,
        p50: f64,
        rss_kib: Option<u64>,
        windows: u64,
        cached: u64,
    ) -> PathBuf {
        let p = run(dir, name, scenario, rate, 0, p50);
        let mut v = read_json(&p).unwrap();
        v["requests"] = json!({"file": "benign.jsonl", "sha256": sha,
                               "count": distinct, "distinct": distinct});
        v["variant"] = json!(variant);
        std::fs::write(&p, v.to_string()).unwrap();
        let due = rate * 12;
        let mut srv = if scenario == "P1" {
            json!({"lines": due, "statuses": {"200": due}, "actions": {"-": due},
                   "reasons": {"-": due}, "error_log_alerts": 0})
        } else {
            json!({"lines": due, "statuses": {"200": due}, "actions": {"allow": due},
                   "reasons": {"-": due - 3, "ml.xss": 3}, "error_log_alerts": 0,
                   "bundle": format!("sha256:{}", variant.repeat(64)),
                   "ml": {"prefiltered": due, "cached": cached, "scored": 4 * due - cached,
                          "windows_requests": due, "windows_sum": windows * due,
                          "log_phase_dropped": 0}})
        };
        if let Some(k) = rss_kib {
            srv["shriked_peak_rss_kib"] = json!(k);
        }
        server(dir, name, srv);
        p
    }

    fn gate<'a>(j: &'a Value, name: &str) -> &'a Value {
        j["gates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["gate"] == name)
            .unwrap_or_else(|| panic!("no gate {name}: {}", j["gates"]))
    }

    fn failed_checks(g: &Value) -> Vec<String> {
        g["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["pass"] == false)
            .map(|c| c["check"].as_str().unwrap().to_string())
            .collect()
    }

    const P4_A: &str = "P4 at 5000 rps, benign.jsonl (aaaaaaaaaaaa), a";

    /// Two bundles replayed against one P1 baseline of the same request
    /// set: one P4 gate each, with the memory gate. Detect-mode reasons do
    /// not make a P4 run invalid; fail-open does.
    #[test]
    fn p4_gates_per_variant_against_the_replay_baseline() {
        let d = dir("p4");
        let p4 = |name: &str, variant: &str, p50: f64, rss: Option<u64>| {
            replay_run(
                &d.0, name, "P4", 5_000, SET_A, 60_000, variant, p50, rss, 3, 1000,
            )
        };
        let p1 = replay_run(
            &d.0, "p1", "P1", 5_000, SET_A, 60_000, "", 300.0, None, 0, 0,
        );
        let runs = vec![
            p1.clone(),
            p4("p4-a", "a", 600.0, Some(280 * 1024)),
            p4("p4-e", "e", 800.0, Some(290 * 1024)),
            // A link P1 at another rate does not serve as P4's baseline.
            run(&d.0, "p1-get", "P1", 20_000, 0, 100.0),
        ];
        let (j, md) = build(&runs, &[], true).unwrap();
        let a = gate(&j, P4_A);
        assert_eq!(a["pass"], true, "{a}");
        // Added p50 500 µs, p99 1500 µs: latency passes. 290 MiB passes
        // under a MiB reading of "300 MB" and fails under the spec's.
        let e = gate(&j, "P4 at 5000 rps, benign.jsonl (aaaaaaaaaaaa), e");
        assert_eq!(e["pass"], false, "{e}");
        assert_eq!(failed_checks(e), ["shriked peak resident memory"]);
        assert_eq!(gate(&j, "P5 at 500 rps")["result"], "not run");
        assert!(
            md.contains("| P4 (e) | 5000 | replay benign.jsonl (aaaaaaaaaaaa) | 1 | 800 |"),
            "{md}"
        );
        // The ML table: cache share and set size beside the requests sent.
        assert!(
            md.contains("| P4 (a) | benign.jsonl (aaaaaaaaaaaa) | 60000 | 60000 | sha256:aaaaaaaaaaaa | 20.0% | 0.3% | 79.7% | 3.0 |"),
            "{md}"
        );
        let g = &j["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["variant"] == "a")
            .unwrap();
        assert_eq!(g["requests"]["sha256"], SET_A);
        assert_eq!(g["requests"]["sent_max"], 60_000);
        assert_eq!(g["ml"]["cached"], 1000);
        assert_eq!(g["bundles"][0], format!("sha256:{}", "a".repeat(64)));

        // Without the memory figure, or with a fail-open, the gate fails.
        let runs = vec![p1.clone(), p4("p4-a", "a", 600.0, None)];
        let (j, _) = build(&runs, &[], true).unwrap();
        assert_eq!(
            failed_checks(gate(&j, P4_A)),
            ["shriked peak resident memory"]
        );
        let due = 5_000 * 12;
        server(
            &d.0,
            "p4-a",
            json!({"lines": due, "statuses": {"200": due},
                   "actions": {"allow": due - 1, "fail_open": 1},
                   "reasons": {"-": due - 1, "deadline": 1}, "error_log_alerts": 0,
                   "shriked_peak_rss_kib": 1024}),
        );
        let (j, _) = build(&runs, &[], true).unwrap();
        let g = gate(&j, P4_A);
        assert_eq!(g["pass"], false, "{g}");
        assert_eq!(group(&j, "P4", 5_000)["fail_open"], 1);
    }

    /// The baseline pairs by the set's digest: a P1 of another set with the
    /// same file name is not P4's baseline, and P4 then has none.
    #[test]
    fn p4_without_a_baseline_of_its_set_fails() {
        let d = dir("p4-nobase");
        let runs = vec![
            replay_run(
                &d.0, "p1", "P1", 5_000, SET_B, 60_000, "", 300.0, None, 0, 0,
            ),
            replay_run(
                &d.0,
                "p4",
                "P4",
                5_000,
                SET_A,
                60_000,
                "a",
                400.0,
                Some(1024),
                3,
                0,
            ),
        ];
        let (j, _) = build(&runs, &[], true).unwrap();
        let g = gate(&j, P4_A);
        assert_eq!(
            failed_checks(g),
            ["added latency", "P1 baseline valid"],
            "{g}"
        );
        let measured: Vec<&str> = g["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["pass"] == false)
            .map(|c| c["measured"].as_str().unwrap())
            .collect();
        assert_eq!(measured, ["no P1", "no P1"]);
    }

    /// P4's cached share must be the set's own: a run that passes over the
    /// set more than once is compared with a one-pass run of the same set
    /// and variant (here at a lower rate) and fails more than 5 points
    /// above it, or without one.
    #[test]
    fn p4_cached_share_is_the_sets_own() {
        let d = dir("p4-cache");
        // 20,000 distinct requests: one pass at 1,000 rps (12,000 sent),
        // three at 5,000 rps (60,000 sent). Shares: cached / (5 x sent).
        let one_pass = replay_run(
            &d.0,
            "p4-1k",
            "P4",
            1_000,
            SET_A,
            20_000,
            "a",
            400.0,
            Some(1024),
            3,
            6_000,
        );
        let p1 = replay_run(
            &d.0, "p1", "P1", 5_000, SET_A, 20_000, "", 300.0, None, 0, 0,
        );
        let long = |cached: u64| {
            let r = replay_run(
                &d.0,
                "p4",
                "P4",
                5_000,
                SET_A,
                20_000,
                "a",
                400.0,
                Some(1024),
                3,
                cached,
            );
            let cache = |j: &Value| {
                gate(j, P4_A)["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| c["check"] == "cached share is the set's own")
                    .unwrap()
                    .clone()
            };
            let with = build(&[p1.clone(), one_pass.clone(), r.clone()], &[], true)
                .unwrap()
                .0;
            let without = build(&[p1.clone(), r], &[], true).unwrap().0;
            (cache(&with), cache(&without))
        };
        // One pass: 10.0% cached. 14.0% is within 5 points, 16.0% is not.
        let (c, alone) = long(42_000);
        assert_eq!(c["pass"], true, "{c}");
        assert_eq!(c["measured"], "cached 14.0%, one pass 10.0%");
        assert_eq!(alone["pass"], false, "{alone}");
        assert!(
            alone["measured"]
                .as_str()
                .unwrap()
                .contains("no one-pass run"),
            "{alone}"
        );
        let (c, _) = long(48_000);
        assert_eq!(c["pass"], false, "{c}");
        assert_eq!(c["measured"], "p4.json: cached 16.0%, one pass 10.0%");
    }

    const P5_A: &str = "P5 at 500 rps, benign.jsonl (aaaaaaaaaaaa), a";

    /// P5 passes with every request at 32 windows, nothing cached and a set
    /// as large as what was sent; it fails on a fail-open, on cache hits,
    /// on fewer windows and on a set smaller than the run.
    #[test]
    fn p5_gate() {
        let d = dir("p5");
        let due = 500 * 12;
        let p1 = replay_run(&d.0, "p1", "P1", 500, SET_A, due, "", 300.0, None, 0, 0);
        let p5 = |distinct: u64, windows: u64, cached: u64| {
            let r = replay_run(
                &d.0, "p5", "P5", 500, SET_A, distinct, "a", 2000.0, None, windows, cached,
            );
            build(&[p1.clone(), r], &[], true).unwrap().0
        };
        let j = p5(due, 32, 0);
        let g = gate(&j, P5_A);
        assert_eq!(g["pass"], true, "{g}");

        let cases: [(u64, u64, u64, &str); 3] = [
            (due, 32, 5, "5 fields answered from the score cache"),
            (due, 31, 0, "not 32 each"),
            (due - 1, 32, 0, "repeats can be answered from the cache"),
        ];
        for (distinct, windows, cached, finding) in cases {
            let j = p5(distinct, windows, cached);
            let g = gate(&j, P5_A);
            assert_eq!(g["pass"], false, "{g}");
            let c = g["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["pass"] == false)
                .unwrap();
            assert!(
                c["check"]
                    .as_str()
                    .unwrap()
                    .starts_with("every request scored"),
                "{c}"
            );
            assert!(c["measured"].as_str().unwrap().contains(finding), "{c}");
        }

        // A deadline failure shows as fail-open in the access log.
        p5(due, 32, 0);
        server(
            &d.0,
            "p5",
            json!({"lines": due, "statuses": {"200": due},
                   "actions": {"allow": due - 1, "fail_open": 1},
                   "reasons": {"-": due - 1, "deadline": 1}, "error_log_alerts": 0,
                   "ml": {"prefiltered": 0, "cached": 0, "scored": 4 * due,
                          "windows_requests": due, "windows_sum": 32 * due,
                          "log_phase_dropped": 0}}),
        );
        let runs = [p1.clone(), d.0.join("p5.json")];
        let (j, _) = build(&runs, &[], true).unwrap();
        let g = gate(&j, P5_A);
        assert_eq!(
            failed_checks(g),
            ["every request through the daemon and allowed (access log)"],
            "{g}"
        );
    }
}
