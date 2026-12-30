//! `shrike-bench`: the load generator, stub upstream and report of the
//! performance method of spec 11.4. See README.md and dev-docs/bench.md.

mod hist;
mod http;
mod load;
mod p5;
mod replay;
mod report;
mod upstream;

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const USAGE: &str = "\
usage:
  shrike-bench upstream [--listen ADDR] [--response-bytes N]
  shrike-bench load --target HOST:PORT --rate RPS [--duration S] [--warmup S]
                    [--connections N] [--threads N] [--body-bytes N] [--path P]
                    [--host H] [--timeout-ms N] [--scenario NAME] [--label L]
                    [--requests FILE.jsonl] [--variant NAME] [--out FILE]
  shrike-bench report [--machine NAME=FILE]... [--reference-machine]
                      [--out FILE] [--markdown FILE] RUN.json...
  shrike-bench p5-set --count N --out FILE.jsonl [--seed S] [--prefilter V]
                      [--host H]
";

/// Command-line arguments: `--key value` pairs, flags and positionals.
struct Args {
    pairs: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Args {
    fn parse(argv: impl Iterator<Item = String>, flags: &[&str]) -> Result<Args, String> {
        let mut a = Args {
            pairs: Vec::new(),
            flags: Vec::new(),
            positional: Vec::new(),
        };
        let mut it = argv.peekable();
        while let Some(x) = it.next() {
            if let Some(k) = x.strip_prefix("--") {
                if flags.contains(&k) {
                    a.flags.push(k.to_string());
                } else {
                    let v = it.next().ok_or(format!("--{k} needs a value"))?;
                    a.pairs.push((k.to_string(), v));
                }
            } else {
                a.positional.push(x);
            }
        }
        Ok(a)
    }

    fn take(&mut self, k: &str) -> Option<String> {
        let i = self.pairs.iter().rposition(|(x, _)| x == k)?;
        let v = self.pairs.remove(i).1;
        if self.pairs.iter().any(|(x, _)| x == k) {
            // Repeated options are only allowed through `take_all`.
            self.pairs.retain(|(x, _)| x != k);
        }
        Some(v)
    }

    fn take_all(&mut self, k: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.pairs.retain(|(x, v)| {
            if x == k {
                out.push(v.clone());
                false
            } else {
                true
            }
        });
        out
    }

    fn num<T: std::str::FromStr>(&mut self, k: &str, default: T) -> Result<T, String> {
        match self.take(k) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("--{k}: not a number: {v}")),
        }
    }

    fn secs(&mut self, k: &str, default: f64) -> Result<Duration, String> {
        let s: f64 = self.num(k, default)?;
        Duration::try_from_secs_f64(s).map_err(|_| format!("--{k}: not a duration: {s}"))
    }

    fn finish(self) -> Result<Vec<String>, String> {
        if let Some((k, _)) = self.pairs.first() {
            return Err(format!("unknown option --{k}"));
        }
        Ok(self.positional)
    }
}

fn resolve(s: &str) -> Result<SocketAddr, String> {
    s.to_socket_addrs()
        .map_err(|e| format!("{s}: {e}"))?
        .next()
        .ok_or_else(|| format!("{s}: no address"))
}

fn main() -> ExitCode {
    let mut argv = std::env::args().skip(1);
    let cmd = argv.next().unwrap_or_default();
    let r = match cmd.as_str() {
        "upstream" => cmd_upstream(argv),
        "load" => cmd_load(argv),
        "report" => cmd_report(argv),
        "p5-set" => cmd_p5_set(argv),
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("shrike-bench {cmd}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_upstream(argv: impl Iterator<Item = String>) -> Result<(), String> {
    let mut a = Args::parse(argv, &[])?;
    let listen = resolve(&a.take("listen").unwrap_or("127.0.0.1:8081".into()))?;
    let response_bytes = a.num("response-bytes", 3)?;
    if !a.finish()?.is_empty() {
        return Err("unexpected argument".into());
    }
    upstream::serve(listen, response_bytes).map_err(|e| e.to_string())
}

fn hist_json(h: &hist::Histogram) -> Value {
    let us = |ns: u64| ns as f64 / 1000.0;
    json!({
        "count": h.len(),
        "min": us(h.min()),
        "p50": us(h.quantile(0.5)),
        "p90": us(h.quantile(0.9)),
        "p99": us(h.quantile(0.99)),
        "p99_9": us(h.quantile(0.999)),
        "p99_99": us(h.quantile(0.9999)),
        "max": us(h.max()),
        "mean": h.mean() / 1000.0,
    })
}

fn tally_json(t: &load::Tally) -> Value {
    json!({
        "due": t.due,
        "ok": t.ok,
        "ok_in_window": t.ok_in_window,
        "bad_status": t.bad_status,
        "io_errors": t.io_errors,
        "timeouts": t.timeouts,
        "unsent": t.unsent,
        "errors": t.errors(),
    })
}

fn cmd_load(argv: impl Iterator<Item = String>) -> Result<(), String> {
    let mut a = Args::parse(argv, &[])?;
    let target_s = a.take("target").ok_or("--target is required")?;
    let target = resolve(&target_s)?;
    let rate: u64 = a.num("rate", 0)?;
    if rate == 0 {
        return Err("--rate is required and must be positive".into());
    }
    let host = a.take("host").unwrap_or("bench.test".into());
    let requests_file = a.take("requests").map(PathBuf::from);
    let set = match &requests_file {
        Some(p) => Some(replay::load(p, &host)?),
        None => None,
    };
    let variant = a.take("variant").unwrap_or_default();
    let body_bytes = a.num("body-bytes", 0)?;
    if set.is_some() && body_bytes != 0 {
        return Err("--body-bytes and --requests exclude each other".into());
    }
    let requests_json = match (&requests_file, &set) {
        (Some(p), Some(s)) => json!({
            "file": p.file_name().map(|n| n.to_string_lossy().into_owned()),
            "sha256": s.sha256,
            "count": s.requests.len(),
            "distinct": s.distinct,
            "with_body": s.with_body,
            "mean_bytes": s.bytes as f64 / s.requests.len() as f64,
        }),
        _ => Value::Null,
    };
    let opts = load::LoadOpts {
        target,
        host,
        path: a.take("path").unwrap_or("/".into()),
        body_bytes,
        requests: set.map(|s| s.requests.into()),
        rate,
        warmup: a.secs("warmup", 10.0)?,
        duration: a.secs("duration", 60.0)?,
        connections: a.num("connections", 128)?,
        threads: a.num("threads", 2)?,
        timeout: Duration::from_millis(a.num("timeout-ms", 2000)?),
    };
    let scenario = a.take("scenario").unwrap_or("custom".into());
    let label = a.take("label").unwrap_or_else(|| scenario.clone());
    let out = a.take("out").map(PathBuf::from);
    if !a.finish()?.is_empty() {
        return Err("unexpected argument".into());
    }
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let r = load::run(&opts).map_err(|e| e.to_string())?;
    // Only responses that arrived inside the window count: a server that
    // falls behind would otherwise reach the target by answering the
    // backlog after it.
    let achieved = r.measured.ok_in_window as f64 / opts.duration.as_secs_f64();
    let drain = r.elapsed.as_secs_f64() - (opts.warmup + opts.duration).as_secs_f64();
    let statuses: serde_json::Map<String, Value> = r
        .statuses
        .iter()
        .map(|(s, c)| (s.to_string(), json!(c)))
        .collect();
    let v = json!({
        "kind": "shrike-bench run",
        "version": env!("CARGO_PKG_VERSION"),
        "scenario": scenario,
        "label": label,
        "started_unix": started,
        "target": target_s,
        "method": if opts.requests.is_some() {
            "replay"
        } else if opts.body_bytes == 0 {
            "GET"
        } else {
            "POST"
        },
        "body_bytes": opts.body_bytes,
        "requests": requests_json,
        "variant": variant,
        "rate": opts.rate,
        "warmup_s": opts.warmup.as_secs_f64(),
        "duration_s": opts.duration.as_secs_f64(),
        "connections": opts.connections,
        "threads": opts.threads,
        "timeout_ms": opts.timeout.as_millis() as u64,
        "achieved_rps": achieved,
        "elapsed_s": r.elapsed.as_secs_f64(),
        "drain_s": drain.max(0.0),
        "max_queue": r.max_queue,
        "measured": tally_json(&r.measured),
        "total": tally_json(&r.total),
        "statuses": statuses,
        "latency_us": hist_json(&r.latency),
        "service_us": hist_json(&r.service),
    });
    eprintln!(
        "{label}: {rate} rps for {:.0} s: ok {} errors {} achieved {achieved:.0} rps, drain {:.0} ms; \
         latency p50 {:.0} µs p99 {:.0} µs p99.9 {:.0} µs max {:.0} µs; max queue {}",
        opts.duration.as_secs_f64(),
        r.measured.ok,
        r.measured.errors(),
        drain.max(0.0) * 1000.0,
        r.latency.quantile(0.5) as f64 / 1000.0,
        r.latency.quantile(0.99) as f64 / 1000.0,
        r.latency.quantile(0.999) as f64 / 1000.0,
        r.latency.max() as f64 / 1000.0,
        r.max_queue,
    );
    let text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())? + "\n";
    match out {
        Some(p) => std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display())),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn cmd_p5_set(argv: impl Iterator<Item = String>) -> Result<(), String> {
    let mut a = Args::parse(argv, &[])?;
    let count: usize = a.num("count", 0)?;
    let out = PathBuf::from(a.take("out").ok_or("--out is required")?);
    let seed: u64 = a.num("seed", 1)?;
    let version: u32 = a.num("prefilter", 2)?;
    let host = a.take("host").unwrap_or("bench.test".into());
    if !a.finish()?.is_empty() {
        return Err("unexpected argument".into());
    }
    if count == 0 || count > replay::MAX_REQUESTS {
        return Err(format!("--count must be 1 to {}", replay::MAX_REQUESTS));
    }
    let prefilter = shrike_core::Prefilter::from_version(version)
        .ok_or_else(|| format!("--prefilter {version}: unknown version"))?;
    let distinct = p5::write(&out, count, seed, &host, prefilter)?;
    println!(
        "{}",
        json!({
            "requests": count,
            "windows_per_request": p5::WINDOWS,
            "distinct_scored_values": distinct,
            "prefilter_version": version,
            "seed": seed,
        })
    );
    Ok(())
}

fn cmd_report(argv: impl Iterator<Item = String>) -> Result<(), String> {
    let mut a = Args::parse(argv, &["reference-machine"])?;
    let mut machines = Vec::new();
    for m in a.take_all("machine") {
        let (name, file) = m
            .split_once('=')
            .ok_or_else(|| format!("--machine {m}: expected NAME=FILE"))?;
        let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        machines.push((name.to_string(), text));
    }
    let reference = a.flags.iter().any(|f| f == "reference-machine");
    let out = a.take("out").map(PathBuf::from);
    let markdown = a.take("markdown").map(PathBuf::from);
    let runs: Vec<PathBuf> = a.finish()?.into_iter().map(PathBuf::from).collect();
    if runs.is_empty() {
        return Err("no run files".into());
    }
    let (j, md) = report::build(&runs, &machines, reference)?;
    let text = serde_json::to_string_pretty(&j).map_err(|e| e.to_string())? + "\n";
    match out {
        Some(p) => std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))?,
        None => print!("{text}"),
    }
    match markdown {
        Some(p) => std::fs::write(&p, &md).map_err(|e| format!("{}: {e}", p.display()))?,
        None => eprint!("{md}"),
    }
    Ok(())
}
