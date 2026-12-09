//! Combines run files into the added-latency report of spec 11.4.
//!
//! Runs are grouped by scenario, rate and body size. A group's figure is
//! the median over its runs (repeats) of each run's percentile. Added
//! latency is the difference to the P1 group with the same rate and body
//! size.
//!
//! Every run file `X.json` needs `X.server.json` beside it: the counts of
//! the nginx access log (`scripts/bench server-counts`). A run is valid
//! only if nginx logged exactly the requests that were due, all with
//! status 200, without an alert in its error log, and, for P2 and P3, every
//! one allowed by the daemon with no reason (no fail-open, no daemon-side
//! failure), or, for P1, none inspected. A gate passes only if every run of
//! its group and of its P1 baseline is valid and error-free.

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
}

/// The gates of spec 11.4 that the link benchmark answers.
const GATES: &[Gate] = &[
    Gate {
        scenario: "P2",
        rate: 20_000,
        body_bytes: 0,
        latency_us: Some((100.0, 500.0)),
    },
    Gate {
        scenario: "P2",
        rate: 40_000,
        body_bytes: 0,
        latency_us: None,
    },
    Gate {
        scenario: "P3",
        rate: 10_000,
        body_bytes: 4096,
        latency_us: Some((200.0, 1000.0)),
    },
];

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
    /// What makes runs of this group invalid, one line per finding.
    problems: Vec<String>,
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
    let mut groups: BTreeMap<(String, u64, u64), Group> = BTreeMap::new();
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
        let g = groups.entry((scenario.clone(), rate, body)).or_default();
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
         reason (P2, P3) or not inspected (P1).\n"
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
    for ((scenario, rate, body), g) in &groups {
        let base = (scenario != "P1")
            .then(|| groups.get(&("P1".to_string(), *rate, *body)))
            .flatten();
        let added = base.map(|b| {
            (
                median(&g.p50) - median(&b.p50),
                median(&g.p99) - median(&b.p99),
            )
        });
        added_of.insert((scenario.clone(), *rate, *body), (added, g, base));
        let request = if *body == 0 {
            "GET".to_string()
        } else {
            format!("POST {body} B")
        };
        let fmt = |x: f64| format!("{x:.0}");
        let (a50, a99) = match added {
            Some((a, b)) => (format!("{a:+.0}"), format!("{b:+.0}")),
            None => ("".into(), "".into()),
        };
        let _ = writeln!(
            md,
            "| {scenario} | {rate} | {request} | {} | {} | {} | {} | {} | {} | {a50} | {a99} | {} | {} | {:.1} | {} |",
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
            "drain_s_max": largest(&g.drain_s),
            "valid": g.problems.is_empty(),
            "problems": g.problems,
        }));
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
        let key = (gate.scenario.to_string(), gate.rate, gate.body_bytes);
        let name = format!("{} at {} rps", gate.scenario, gate.rate);
        let Some((added, g, base)) = added_of.get(&key) else {
            let _ = writeln!(md, "| {name} | | not run | |");
            gates.push(json!({"gate": name, "result": "not run"}));
            continue;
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
        let mut jchecks = Vec::new();
        for (what, limit, measured, pass) in &checks {
            let result = match (pass, reference_machine) {
                (true, true) => "pass",
                (false, true) => "fail",
                (true, false) => "pass (indicative)",
                (false, false) => "fail (indicative)",
            };
            let _ = writeln!(md, "| {name}: {what} | {limit} | {measured} | {result} |");
            jchecks
                .push(json!({"check": what, "limit": limit, "measured": measured, "pass": pass}));
        }
        gates.push(json!({
            "gate": name,
            "pass": checks.iter().all(|c| c.3),
            "checks": jchecks,
        }));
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
}
