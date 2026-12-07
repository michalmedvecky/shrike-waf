//! Combines run files into the added-latency report of spec 11.4.
//!
//! Runs are grouped by scenario, rate and body size. A group's figure is
//! the median over its runs (repeats) of each run's percentile. Added
//! latency is the difference to the P1 group with the same rate and body
//! size. Each run file `X.json` may have a `X.server.json` beside it with
//! the counts from the nginx access log; its `fail_open` count enters the
//! report.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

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
    max: Vec<f64>,
    service_p50: Vec<f64>,
    achieved: Vec<f64>,
    errors: u64,
    due: u64,
    fail_open: Option<u64>,
    inspected: Option<u64>,
    lines: Option<u64>,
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

fn spread(v: &[f64]) -> (f64, f64) {
    let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (lo, hi)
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

/// Builds the report from run files. Returns the JSON and the Markdown.
pub fn build(
    runs: &[PathBuf],
    machines: &[(String, String)],
    reference_machine: bool,
) -> Result<(Value, String), String> {
    let mut groups: BTreeMap<(String, u64, u64), Group> = BTreeMap::new();
    for p in runs {
        let r = read_json(p)?;
        let scenario = r["scenario"]
            .as_str()
            .ok_or_else(|| format!("{}: no scenario", p.display()))?
            .to_string();
        let rate = num(&r, &["rate"]).map_err(|e| format!("{}: {e}", p.display()))? as u64;
        let body = num(&r, &["body_bytes"]).map_err(|e| format!("{}: {e}", p.display()))? as u64;
        let g = groups.entry((scenario, rate, body)).or_default();
        let f = |path: &[&str]| num(&r, path).map_err(|e| format!("{}: {e}", p.display()));
        g.files.push(
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        g.p50.push(f(&["latency_us", "p50"])?);
        g.p99.push(f(&["latency_us", "p99"])?);
        g.p999.push(f(&["latency_us", "p99_9"])?);
        g.max.push(f(&["latency_us", "max"])?);
        g.service_p50.push(f(&["service_us", "p50"])?);
        g.achieved.push(f(&["achieved_rps"])?);
        g.errors += f(&["measured", "errors"])? as u64;
        g.due += f(&["measured", "due"])? as u64;
        let sp = server_file(p);
        if sp.exists() {
            let s = read_json(&sp)?;
            let get = |k: &str| s["actions"][k].as_u64().unwrap_or(0);
            *g.fail_open.get_or_insert(0) += get("fail_open") + get("fail_closed");
            let lines = s["lines"].as_u64().unwrap_or(0);
            *g.lines.get_or_insert(0) += lines;
            *g.inspected.get_or_insert(0) += lines - get("-").min(lines);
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
         Each figure is the median over the runs of that row; added = row minus P1 at the \
         same rate and body size.\n"
    );
    let _ = writeln!(
        md,
        "| Scenario | Rate (rps) | Request | Runs | p50 | p99 | p99.9 | max | Added p50 | Added p99 | Errors | Fail-open | Achieved rps |"
    );
    let _ = writeln!(
        md,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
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
        added_of.insert((scenario.clone(), *rate, *body), (added, g));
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
            "| {scenario} | {rate} | {request} | {} | {} | {} | {} | {} | {a50} | {a99} | {} | {} | {} |",
            g.p50.len(),
            fmt(median(&g.p50)),
            fmt(median(&g.p99)),
            fmt(median(&g.p999)),
            fmt(spread(&g.max).1),
            g.errors,
            g.fail_open.map_or("n/a".into(), |n| n.to_string()),
            fmt(spread(&g.achieved).0),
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
                "max": spread(&g.max).1,
            },
            "service_us_p50": median(&g.service_p50),
            "added_us": added.map(|(a, b)| json!({"p50": a, "p99": b})),
            "due": g.due,
            "errors": g.errors,
            "fail_open": g.fail_open,
            "nginx_log_lines": g.lines,
            "inspected": g.inspected,
            "achieved_rps_min": spread(&g.achieved).0,
        }));
    }

    let mut gates = Vec::new();
    let _ = writeln!(md, "\n| Gate (spec 11.4) | Limit | Measured | Result |");
    let _ = writeln!(md, "| --- | --- | --- | --- |");
    for gate in GATES {
        let key = (gate.scenario.to_string(), gate.rate, gate.body_bytes);
        let name = format!("{} at {} rps", gate.scenario, gate.rate);
        let Some((added, g)) = added_of.get(&key) else {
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
            "fail-open".into(),
            "0".into(),
            g.fail_open.map_or("not counted".into(), |n| n.to_string()),
            g.fail_open == Some(0),
        ));
        let achieved = spread(&g.achieved).0;
        checks.push((
            "achieved rate".into(),
            format!("≥ {:.0} rps", gate.rate as f64 * 0.99),
            format!("{achieved:.0} rps"),
            achieved >= gate.rate as f64 * 0.99,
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

    fn run_file(dir: &Path, name: &str, scenario: &str, rate: u64, body: u64, p50: f64) -> PathBuf {
        let p = dir.join(format!("{name}.json"));
        let v = json!({
            "scenario": scenario, "rate": rate, "body_bytes": body,
            "latency_us": {"p50": p50, "p99": p50 * 3.0, "p99_9": p50 * 5.0, "max": p50 * 9.0},
            "service_us": {"p50": p50},
            "achieved_rps": rate as f64,
            "measured": {"errors": 0, "due": rate * 10},
        });
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }

    #[test]
    fn added_latency_and_gates() {
        let dir = std::env::temp_dir().join(format!("shrike-bench-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let runs = vec![
            run_file(&dir, "p1-a", "P1", 20_000, 0, 200.0),
            run_file(&dir, "p1-b", "P1", 20_000, 0, 220.0),
            run_file(&dir, "p2-a", "P2", 20_000, 0, 260.0),
            run_file(&dir, "p2-b", "P2", 20_000, 0, 280.0),
            run_file(&dir, "p3", "P3", 10_000, 4096, 500.0),
        ];
        std::fs::write(
            dir.join("p2-a.server.json"),
            json!({"lines": 200000, "actions": {"allow": 199999, "fail_open": 1}}).to_string(),
        )
        .unwrap();
        let (j, md) = build(&runs, &[("a".into(), "4 vCPU".into())], false).unwrap();
        let g = &j["groups"];
        let p2 = g
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["scenario"] == "P2")
            .unwrap();
        assert_eq!(p2["added_us"]["p50"], 60.0);
        assert_eq!(p2["added_us"]["p99"], 180.0);
        assert_eq!(p2["fail_open"], 1);
        let gates = j["gates"].as_array().unwrap();
        assert_eq!(gates[0]["pass"], false, "one fail-open");
        assert_eq!(gates[1]["result"], "not run");
        // P3 has no P1 at its rate: no added latency, so it cannot pass.
        assert_eq!(gates[2]["pass"], false);
        assert!(md.contains("Not the reference machine"));
        assert!(md.contains("| P2 | 20000 | GET | 2 | 270 | 810 |"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
