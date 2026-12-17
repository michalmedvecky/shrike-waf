//! `shrikectl status`: `GET /v1/status`, then `GET /healthz`.
//!
//! Exit 0 when the daemon answers, `/healthz` says `ok` and every engine
//! is `ready`; 1 otherwise, after printing what it could read.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use shrike_admin_client::types::{ConnectorKind, EngineHealthState, Status};

use crate::Output;
use crate::api::Api;
use crate::problem::{ClientProblem, Failure};
use crate::redact::Rule;

/// What `--output redacted` shows of `Status`: what the daemon itself
/// reports. Dropped: `instance.labels` (operator free text), connector
/// `pid` and `address`.
pub static STATUS: Rule = Rule::Object(&[
    ("version", Rule::Scalar),
    ("commit", Rule::Scalar),
    ("instance", Rule::Object(&[("name", Rule::Scalar)])),
    ("started_at", Rule::Scalar),
    ("revision", Rule::Scalar),
    (
        "connectors",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("connected_at", Rule::Scalar),
            ("streams_in_flight", Rule::Scalar),
        ])),
    ),
    (
        "engines",
        Rule::Array(&Rule::Object(&[
            ("config", Rule::Scalar),
            ("engine", Rule::Scalar),
            ("state", Rule::Scalar),
            ("reason", Rule::Scalar),
            ("phases", Rule::Array(&Rule::Scalar)),
        ])),
    ),
]);

/// Runs `status`.
pub fn run(api: &Api, mode: Output, out: &mut dyn Write) -> Result<(), Failure> {
    let status = api.call(|c| c.get_status())?;
    let health = api.call(|c| c.get_health()).err();
    let human = || render(&status.value, now_unix());
    crate::emit(out, mode, &status.raw, &STATUS, human)?;
    if let Some(f) = health {
        return Err(f);
    }
    let not_ready: Vec<String> = status
        .value
        .engines
        .iter()
        .filter(|e| e.state != EngineHealthState::Ready)
        .map(|e| format!("{} {}", e.config.as_str(), e.state))
        .collect();
    if !not_ready.is_empty() {
        return Err(Failure::client(
            ClientProblem::NotReady,
            format!(
                "not every engine is ready ({}); see journalctl -u shriked",
                not_ready.join(", ")
            ),
        ));
    }
    Ok(())
}

/// The human view (design section 2).
fn render(s: &Status, now: Option<i64>) -> String {
    let uptime = match (parse_rfc3339(&s.started_at), now) {
        (Some(start), Some(now)) => format!("up {}", duration(now - start)),
        _ => format!("started {}", s.started_at.as_str()),
    };
    let mut text = format!(
        "shriked {} on {}, {uptime}, revision {}\n",
        s.version,
        s.instance.name.as_str(),
        *s.revision
    );
    let unix = s
        .connectors
        .iter()
        .filter(|c| c.kind == ConnectorKind::Unix)
        .count();
    let tcp = s.connectors.len() - unix;
    let kinds = match (unix, tcp) {
        (0, 0) => String::new(),
        (_, 0) => " (unix)".into(),
        (0, _) => " (tcp)".into(),
        _ => format!(" ({unix} unix, {tcp} tcp)"),
    };
    text.push_str(&format!("connectors   {}{kinds}\n", s.connectors.len()));
    if s.engines.is_empty() {
        text.push_str("engines      none\n");
    }
    for (i, e) in s.engines.iter().enumerate() {
        let label = if i == 0 { "engines" } else { "" };
        let reason = e
            .reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        text.push_str(&format!(
            "{label:<13}{} ({}): {}{reason}\n",
            e.config.as_str(),
            e.engine.as_str(),
            e.state
        ));
    }
    text
}

fn now_unix() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// Seconds since the epoch of an RFC 3339 time in UTC
/// (`2026-12-03T08:00:00.000Z`); `None` for anything else.
fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || !s.ends_with('Z') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// `3d 4h`, `4h 12m`, `12m`, `45s`: the two largest units.
fn duration(secs: i64) -> String {
    let s = secs.max(0);
    let (d, h, m) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m")
    } else {
        format!("{s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn example() -> Value {
        json!({
            "version": "0.1.0", "commit": "2085538",
            "instance": {"name": "web-01", "labels": {"env": "CANARY-label"}},
            "started_at": "2026-12-03T08:00:00.000Z", "revision": 7,
            "connectors": [
                {"kind": "unix", "pid": 4123, "connected_at": "2026-12-03T08:00:01.250Z", "streams_in_flight": 3},
                {"kind": "tcp", "address": {"address": "192.0.2.99", "port": 40000},
                 "connected_at": "2026-12-03T08:00:01.250Z", "streams_in_flight": 0}
            ],
            "engines": [
                {"config": "ml-default", "engine": "ml", "state": "ready", "phases": ["request_headers"]},
                {"config": "crs", "engine": "noop", "state": "degraded", "reason": "model loading",
                 "phases": [], "future_field": "CANARY-future"}
            ]
        })
    }

    #[test]
    fn human_view() {
        let s: Status = serde_json::from_value(example()).unwrap();
        let start = parse_rfc3339("2026-12-03T08:00:00.000Z").unwrap();
        let text = render(&s, Some(start + 3 * 86_400 + 4 * 3600 + 59));
        assert_eq!(
            text,
            "shriked 0.1.0 on web-01, up 3d 4h, revision 7\n\
             connectors   2 (1 unix, 1 tcp)\n\
             engines      ml-default (ml): ready\n\
             \x20            crs (noop): degraded (model loading)\n"
        );
        assert!(render(&s, None).contains("started 2026-12-03T08:00:00.000Z"));
    }

    #[test]
    fn redacted_view_keeps_only_what_the_daemon_reports() {
        let r = crate::redact::document(&example(), &STATUS);
        let text = r.to_string();
        assert!(!text.contains("CANARY"), "{text}");
        assert!(!text.contains("192.0.2.99"), "{text}");
        assert!(!text.contains("4123"), "{text}");
        assert_eq!(r["redacted"], true);
        assert_eq!(r["revision"], 7);
        assert_eq!(r["instance"], json!({"name": "web-01"}));
        assert_eq!(r["engines"][1]["reason"], "model loading");
        assert_eq!(
            r["connectors"][0],
            json!({"kind": "unix", "connected_at": "2026-12-03T08:00:01.250Z", "streams_in_flight": 3})
        );
    }

    #[test]
    fn times_and_durations() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2000-03-01T00:00:00.000Z"), Some(951_868_800));
        assert_eq!(parse_rfc3339("2026-12-03T08:00:00+01:00"), None);
        assert_eq!(parse_rfc3339("garbage"), None);
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(12 * 60 + 5), "12m");
        assert_eq!(duration(4 * 3600 + 12 * 60), "4h 12m");
        assert_eq!(duration(-5), "0s");
    }
}
