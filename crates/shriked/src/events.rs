//! The event store in the daemon (W7a, contract C7): the [`ReportSink`]
//! that records finished transactions, and `shriked events export`.
//!
//! The store itself is the `shrike-events` crate. This module only wires it
//! to the daemon's configuration and the request completion path, and hands
//! out what later work packages need: [`Events::store`] for the event
//! endpoints (W7b) and [`Events::counters`] for the metrics (W6,
//! `shrike_events_written_total`, `shrike_events_dropped_total{reason}`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use shrike_core::Transaction;
use shrike_core::pipeline::Report;
use shrike_events::export::{ExportOptions, export};
use shrike_events::{Counters, EventStore, Recorder, Settings, db_path, time};

use crate::config::DaemonConfig;
use crate::report::ReportSink;

impl ReportSink for Recorder {
    fn record(&self, tx: &Transaction, report: &Report) {
        Recorder::record(self, tx, report);
    }
}

/// The event store of a running daemon.
#[derive(Debug, Clone)]
pub struct Events {
    recorder: Arc<Recorder>,
    store: Option<Arc<EventStore>>,
    redaction_off: bool,
}

impl Events {
    /// Opens the store under `state_dir/events/` and starts its writer. A
    /// store that cannot open is logged and stays off: events are dropped
    /// and counted, verdicts continue (C7).
    pub fn start(config: &DaemonConfig) -> Events {
        let e = &config.events;
        let path = db_path(&config.state_dir);
        let settings = Settings {
            max_bytes: e.max_bytes,
            max_age_days: e.max_age_days,
            capture_body_bytes: e.capture_body_bytes as usize,
            clean_sample_ratio: e.clean_sample_ratio,
            redact_names: e.redact_names.clone(),
            redaction_off: e.redaction_off(),
        };
        let (recorder, err) = Recorder::start(&path, &settings);
        if let Some(err) = err {
            tracing::error!(error = %err, "the event store is off; events are dropped and counted");
        }
        let store = if recorder.is_off() {
            None
        } else {
            match EventStore::open(&path) {
                Ok(s) => Some(Arc::new(s)),
                Err(err) => {
                    tracing::error!(error = %err, "the event store cannot be read");
                    None
                }
            }
        };
        let events = Events {
            recorder: Arc::new(recorder),
            store,
            redaction_off: e.redaction_off(),
        };
        events.warn_if_unredacted();
        events
    }

    /// `events.redaction: none` is set: the gauge
    /// `shrike_events_redaction_disabled` reads 1 (C8).
    pub fn redaction_off(&self) -> bool {
        self.redaction_off
    }

    /// Logs an error while `events.redaction: none` is set; called at start
    /// and at every reload (C7 product owner decision 5), so the setting
    /// cannot go unnoticed on a live site.
    pub fn warn_if_unredacted(&self) {
        if self.redaction_off {
            tracing::error!(
                "events.redaction is none: events are stored without redaction or withholding; use it only on a lab or honeypot instance where no real user's data flows"
            );
        }
    }

    /// The sink for [`Options::sink`](crate::Options::sink).
    pub fn sink(&self) -> Arc<dyn ReportSink> {
        Arc::clone(&self.recorder) as Arc<dyn ReportSink>
    }

    /// The read side for the event endpoints (W7b); `None` when the store
    /// is off.
    pub fn store(&self) -> Option<&Arc<EventStore>> {
        self.store.as_ref()
    }

    /// The event counters (C8).
    pub fn counters(&self) -> &Arc<Counters> {
        self.recorder.counters()
    }

    /// Writes what is queued, waiting at most `timeout`.
    pub fn flush(&self, timeout: Duration) -> bool {
        self.recorder.flush(timeout)
    }

    /// Stops the writer on daemon stop: what is queued is written, waiting
    /// at most `timeout`; what is left is counted as dropped. Blocks: call
    /// it from a blocking thread.
    pub fn shutdown(&self, timeout: Duration) -> bool {
        self.recorder.shutdown(timeout)
    }
}

const EXPORT_USAGE: &str = "usage: shriked events export --out DIR [--since TIME] [--until TIME] [--config FILE] [--output json]\n";

/// `shriked events export ...` (C7 "Export"): `args` are the arguments after
/// `export`. Returns the exit code: 0 success, 1 error, 2 usage error.
pub fn export_command(args: &[String], default_config: &str) -> i32 {
    let usage = |m: &str| {
        eprint!("shriked: {m}\n{EXPORT_USAGE}");
        2
    };
    let mut out: Option<PathBuf> = None;
    let mut since = None;
    let mut until = None;
    let mut config: Option<PathBuf> = None;
    let mut json = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        let r = match a.as_str() {
            "--out" => value("--out").map(|v| out = Some(PathBuf::from(v))),
            "--since" => value("--since").map(|v| since = Some(v)),
            "--until" => value("--until").map(|v| until = Some(v)),
            "--config" => value("--config").map(|v| config = Some(PathBuf::from(v))),
            "--output" => value("--output").and_then(|v| {
                if v == "json" {
                    json = true;
                    Ok(())
                } else {
                    Err(format!("--output {v:?} is unknown (only json)"))
                }
            }),
            "--help" | "-h" => {
                print!("{EXPORT_USAGE}");
                return 0;
            }
            other => Err(format!("unknown argument {other:?}")),
        };
        if let Err(m) = r {
            return usage(&m);
        }
    }
    let Some(out) = out else {
        return usage("--out is required");
    };
    let now = time::now_ms();
    let parse = |name: &str, v: Option<String>| match v {
        None => Ok(None),
        Some(v) => time::parse_filter(&v, now).map(Some).ok_or_else(|| {
            format!("{name} {v:?} is not an RFC 3339 time or a duration such as 24h")
        }),
    };
    let (since_ms, until_ms) = match (parse("--since", since), parse("--until", until)) {
        (Ok(s), Ok(u)) => (s, u),
        (Err(m), _) | (_, Err(m)) => return usage(&m),
    };
    let (path, required) = match config {
        Some(p) => (p, true),
        None => (PathBuf::from(default_config), false),
    };
    let cfg = match DaemonConfig::load(&path, required) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let opts = ExportOptions {
        db: db_path(&cfg.state_dir),
        out,
        since_ms,
        until_ms,
        instance: cfg.instance.name.clone(),
        shriked_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    match export(&opts) {
        Ok(m) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&m).unwrap_or_default());
            } else {
                println!(
                    "exported {} events committed from {} to {} into {}",
                    m.event_count,
                    m.since,
                    m.until,
                    opts.out.display()
                );
            }
            0
        }
        Err(e) => {
            eprintln!("shriked: export failed: {e}");
            1
        }
    }
}
