//! `shrikectl status`: `GET /v1/status`, then `GET /healthz`.
//!
//! Exit 0 when the daemon answers, `/healthz` says `ok` and every engine
//! is `ready`; 1 otherwise, after printing what it could read. The control
//! plane link's state does not change the exit code, except with `--wait`
//! (C10, "`Status.control_plane`"): it reads the status again while the
//! link is `enrolling` or `connecting` and exits 1 unless it ends
//! `connected`.

use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shrike_admin_client::types::{ConnectorKind, ControlPlaneLink, EngineHealthState, Status};

use crate::Output;
use crate::api::{Api, Body};
use crate::problem::{ClientProblem, Failure};
use crate::redact::Rule;

/// What `--output redacted` shows of `Status`: what the daemon itself
/// reports. Dropped: `instance.labels` (operator free text), connector
/// `pid` and `address`, and of the control plane link its `url` and
/// `instance_id` and `last_error.message` (it can quote the control
/// plane's own text).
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
    (
        "control_plane",
        Rule::Object(&[
            ("state", Rule::Scalar),
            (
                "last_error",
                Rule::OrNull(&Rule::Object(&[
                    ("time", Rule::Scalar),
                    ("code", Rule::Scalar),
                ])),
            ),
            ("last_contact_at", Rule::Scalar),
            ("events_pending", Rule::Scalar),
            (
                "delivery",
                Rule::OrNull(&Rule::Object(&[
                    ("digest", Rule::Scalar),
                    (
                        "config_sets",
                        Rule::Array(&Rule::Object(&[
                            ("name", Rule::Scalar),
                            ("version", Rule::Scalar),
                        ])),
                    ),
                ])),
            ),
        ]),
    ),
]);

/// How often `--wait` reads the status again.
const POLL: Duration = Duration::from_secs(1);

/// `--wait`: a whole number of seconds, minutes or hours (`60s`, `2m`,
/// `1h`; a bare number is seconds).
pub fn parse_wait(s: &str) -> Result<Duration, String> {
    let (n, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => s.split_at(i),
        None => (s, "s"),
    };
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(format!("{s:?} is not a duration such as 60s, 2m or 1h")),
    };
    n.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .map(Duration::from_secs)
        .ok_or_else(|| format!("{s:?} is not a duration such as 60s, 2m or 1h"))
}

/// The link states that pass without the operator (C10).
fn transient(state: &str) -> bool {
    matches!(state, "enrolling" | "connecting")
}

/// Reads the status until the link leaves the transient states or
/// `timeout` passes. A daemon that does not answer yet (just restarted)
/// is read again too.
fn wait(api: &Api, timeout: Duration, poll: Duration) -> Result<Body<Status>, Failure> {
    let deadline = Instant::now() + timeout;
    loop {
        let read = api.call(|c| c.get_status());
        let again = match &read {
            Ok(s) => s
                .value
                .control_plane
                .as_ref()
                .is_some_and(|l| transient(&l.state)),
            Err(f) => f.problem["type"] == "urn:shrike:problem:daemon-unreachable",
        };
        let now = Instant::now();
        if !again || now >= deadline {
            return read;
        }
        std::thread::sleep(poll.min(deadline - now));
    }
}

/// The `--wait` verdict on the link. In `redacted` the message leaves out
/// `last_error.message`, which can quote the control plane.
fn link_failure(
    link: Option<&ControlPlaneLink>,
    timeout: Duration,
    mode: Output,
) -> Option<Failure> {
    let Some(link) = link else {
        return Some(Failure::client(
            ClientProblem::NotConnected,
            format!(
                "there is no control plane link to wait for: {} has no control_plane block",
                crate::discovery::CONFIG_PATH
            ),
        ));
    };
    if link.state == "connected" {
        return None;
    }
    let state = crate::events::clean(&link.state);
    let mut message = if transient(&link.state) {
        format!(
            "the control plane link is still {state} after {}s",
            timeout.as_secs()
        )
    } else {
        format!("the control plane link is {state}")
    };
    match &link.last_error {
        Some(e) if mode == Output::Redacted => message.push_str(&format!(
            "; last error {} at {}",
            crate::events::clean(&e.code),
            e.time.as_str()
        )),
        Some(e) => message.push_str(&format!(
            "; last error {} at {}: {}",
            crate::events::clean(&e.code),
            e.time.as_str(),
            crate::events::clean(&e.message)
        )),
        None => {}
    }
    message.push_str("; see journalctl -u shriked");
    Some(Failure::client(ClientProblem::NotConnected, message))
}

/// Runs `status`, and with `wait` waits for the control plane link first.
pub fn run(
    api: &Api,
    mode: Output,
    wait_for: Option<Duration>,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    run_polling(api, mode, wait_for, POLL, out)
}

fn run_polling(
    api: &Api,
    mode: Output,
    wait_for: Option<Duration>,
    poll: Duration,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let status = match wait_for {
        Some(t) => wait(api, t, poll)?,
        None => api.call(|c| c.get_status())?,
    };
    let health = api.call(|c| c.get_health()).err();
    let human = || render(&status.value, now_unix());
    crate::emit(out, mode, &status.raw, &STATUS, human)?;
    if let Some(t) = wait_for
        && let Some(f) = link_failure(status.value.control_plane.as_ref(), t, mode)
    {
        return Err(f);
    }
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
    if let Some(link) = &s.control_plane {
        text.push_str(&render_link(link, now));
    }
    text
}

/// The control plane link (C10): url, state, last contact, last error,
/// pending events and the active delivery.
fn render_link(l: &ControlPlaneLink, now: Option<i64>) -> String {
    let contact = match l.last_contact_at.as_ref() {
        None => "no contact yet".to_owned(),
        Some(t) => match (parse_rfc3339(t.as_str()), now) {
            (Some(at), Some(now)) => format!("last contact {} ago", duration(now - at)),
            _ => format!("last contact {}", t.as_str()),
        },
    };
    let mut text = format!(
        "control plane {}: {}, {contact}\n",
        crate::events::clean(&l.url),
        crate::events::clean(&l.state)
    );
    if let Some(e) = &l.last_error {
        text.push_str(&format!(
            "  last error {} at {}: {}\n",
            crate::events::clean(&e.code),
            e.time.as_str(),
            crate::events::clean(&e.message)
        ));
    }
    text.push_str(&format!("  pending    {} events\n", l.events_pending));
    match &l.delivery {
        None => text.push_str("  delivery   none\n"),
        Some(d) => {
            let sets: Vec<String> = d
                .config_sets
                .iter()
                .map(|c| format!("{} v{}", crate::events::clean(c.name.as_str()), c.version))
                .collect();
            let sets = if sets.is_empty() {
                "no config sets".to_owned()
            } else {
                sets.join(", ")
            };
            text.push_str(&format!("  delivery   {} ({sets})\n", d.digest.as_str()));
        }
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

    fn link(state: &str) -> Value {
        json!({
            "state": state, "url": "https://CANARY-url.example",
            "instance_id": "01JF8Z3W5V9Q4H2N6M7K8P0R1S",
            "last_contact_at": "2026-12-03T08:00:00.000Z",
            "last_error": {"time": "2026-12-03T07:59:00.000Z", "code": "tls",
                           "message": "CANARY-message from the control plane\u{1b}[31m"},
            "delivery": {"digest": "sha256:d200000000000000000000000000000000000000000000000000000000000000", "config_sets": [
                {"name": "edge", "version": 4}, {"name": "base", "version": 2}]},
            "events_pending": 3, "future": "CANARY-future"
        })
    }

    fn with_link(state: &str) -> Value {
        let mut v = example();
        v["control_plane"] = link(state);
        v
    }

    #[test]
    fn human_view_shows_the_link() {
        let s: Status = serde_json::from_value(with_link("connected")).unwrap();
        let start = parse_rfc3339("2026-12-03T08:00:00.000Z").unwrap();
        let text = render(&s, Some(start + 12));
        assert!(
            text.ends_with(
                "control plane https://CANARY-url.example: connected, last contact 12s ago\n\
                 \x20 last error tls at 2026-12-03T07:59:00.000Z: CANARY-message from the control plane\\u{1b}[31m\n\
                 \x20 pending    3 events\n\
                 \x20 delivery   sha256:d200000000000000000000000000000000000000000000000000000000000000 (edge v4, base v2)\n"
            ),
            "{text}"
        );
        let mut v = with_link("enrolling");
        v["control_plane"]["last_contact_at"] = Value::Null;
        v["control_plane"]["last_error"] = Value::Null;
        v["control_plane"]["delivery"] = Value::Null;
        let s: Status = serde_json::from_value(v).unwrap();
        assert!(
            render(&s, None).ends_with(
                "control plane https://CANARY-url.example: enrolling, no contact yet\n\
                 \x20 pending    3 events\n\
                 \x20 delivery   none\n"
            ),
            "{}",
            render(&s, None)
        );
        // No block, no section.
        let s: Status = serde_json::from_value(example()).unwrap();
        assert!(!render(&s, None).contains("control plane"));
    }

    #[test]
    fn redacted_link_drops_url_and_message() {
        let r = crate::redact::document(&with_link("connected"), &STATUS);
        let text = r.to_string();
        assert!(!text.contains("CANARY"), "{text}");
        assert!(!text.contains("01JF8Z3W"), "{text}");
        assert_eq!(
            r["control_plane"],
            json!({"state": "connected",
                   "last_error": {"time": "2026-12-03T07:59:00.000Z", "code": "tls"},
                   "last_contact_at": "2026-12-03T08:00:00.000Z", "events_pending": 3,
                   "delivery": {"digest": "sha256:d200000000000000000000000000000000000000000000000000000000000000", "config_sets": [
                       {"name": "edge", "version": 4}, {"name": "base", "version": 2}]}})
        );
        let mut v = with_link("enrolling");
        v["control_plane"]["last_error"] = Value::Null;
        v["control_plane"]["delivery"] = Value::Null;
        let r = crate::redact::document(&v, &STATUS);
        assert_eq!(r["control_plane"]["last_error"], Value::Null);
        assert_eq!(r["control_plane"]["delivery"], Value::Null);
    }

    #[test]
    fn wait_durations() {
        assert_eq!(parse_wait("60s"), Ok(Duration::from_secs(60)));
        assert_eq!(parse_wait("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_wait("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_wait("45"), Ok(Duration::from_secs(45)));
        for bad in ["", "s", "1d", "-1s", "1.5m", "m1", "99999999999999999999h"] {
            assert!(parse_wait(bad).is_err(), "{bad}");
        }
    }

    use crate::api::fake;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A daemon whose link goes through `states`, one per status read (the
    /// last repeats); `/healthz` is ok. Returns the number of status reads.
    fn daemon(states: &'static [&'static str]) -> (Api, Rc<Cell<usize>>) {
        let reads = Rc::new(Cell::new(0));
        let n = reads.clone();
        let (api, _) = fake::api(move |r| {
            if r.path.starts_with("/healthz") {
                return fake::json(200, None, json!({"status": "ok"}));
            }
            let i = n.get();
            n.set(i + 1);
            let mut v = example();
            v["engines"] = json!([]);
            if let Some(state) = states.get(i.min(states.len().saturating_sub(1))) {
                v["control_plane"] = link(state);
            }
            fake::json(200, None, v)
        });
        (api, reads)
    }

    fn waited(
        states: &'static [&'static str],
        timeout: Duration,
        mode: Output,
    ) -> (Result<(), Failure>, usize, String) {
        let (api, reads) = daemon(states);
        let mut out = Vec::new();
        let r = run_polling(
            &api,
            mode,
            Some(timeout),
            Duration::from_millis(1),
            &mut out,
        );
        (r, reads.get(), String::from_utf8(out).unwrap())
    }

    #[test]
    fn wait_ends_on_connected() {
        let (r, reads, out) = waited(
            &["enrolling", "connecting", "connected"],
            Duration::from_secs(10),
            Output::Json,
        );
        assert!(r.is_ok(), "{:?}", r.err().map(|f| f.message));
        assert_eq!(reads, 3);
        // One document: the last read.
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["control_plane"]["state"], "connected");
    }

    #[test]
    fn wait_stops_at_a_state_that_needs_the_operator() {
        let (r, reads, _) = waited(
            &["connecting", "credential_rejected", "connected"],
            Duration::from_secs(10),
            Output::Human,
        );
        let f = r.unwrap_err();
        assert_eq!(reads, 2);
        assert_eq!(f.exit, 1);
        assert_eq!(f.problem["type"], "urn:shrike:problem:not-connected");
        assert!(
            f.message.starts_with(
                "the control plane link is credential_rejected; last error tls at \
                 2026-12-03T07:59:00.000Z: CANARY-message"
            ),
            "{}",
            f.message
        );
    }

    #[test]
    fn wait_times_out_on_a_transient_state() {
        let (r, reads, _) = waited(&["connecting"], Duration::from_millis(20), Output::Human);
        let f = r.unwrap_err();
        assert!(reads >= 2, "{reads}");
        assert!(
            f.message
                .starts_with("the control plane link is still connecting after 0s"),
            "{}",
            f.message
        );
    }

    #[test]
    fn wait_without_a_link_fails_and_redacted_leaves_out_the_message() {
        let (r, reads, _) = waited(&[], Duration::from_secs(10), Output::Human);
        assert_eq!(reads, 1);
        assert!(r.unwrap_err().message.contains("no control_plane block"));

        let (r, _, out) = waited(&["conflict"], Duration::from_secs(10), Output::Redacted);
        let f = r.unwrap_err();
        assert!(!out.contains("CANARY"), "{out}");
        assert!(!f.message.contains("CANARY"), "{}", f.message);
        assert!(f.message.contains("last error tls at"), "{}", f.message);
        let shown = crate::redact::problem(&f.problem).to_string();
        assert!(!shown.contains("CANARY"), "{shown}");
    }

    #[test]
    fn wait_reads_again_while_the_daemon_is_unreachable() {
        let reads = Rc::new(Cell::new(0));
        let n = reads.clone();
        let (api, _) = fake::fallible(move |r| {
            if r.path.starts_with("/healthz") {
                return Ok(fake::json(200, None, json!({"status": "ok"})));
            }
            n.set(n.get() + 1);
            if n.get() <= 2 {
                return Err("io: Connection refused (os error 111)".into());
            }
            let mut v = with_link("connected");
            v["engines"] = json!([]);
            Ok(fake::json(200, None, v))
        });
        let mut out = Vec::new();
        let r = run_polling(
            &api,
            Output::Json,
            Some(Duration::from_secs(10)),
            Duration::from_millis(1),
            &mut out,
        );
        assert!(r.is_ok(), "{:?}", r.err().map(|f| f.message));
        assert_eq!(reads.get(), 3);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["control_plane"]["state"], "connected");
    }

    #[test]
    fn link_text_from_the_daemon_is_cleaned() {
        let mut v = with_link("credential\u{1b}[2J_rejected");
        v["control_plane"]["last_error"]["code"] = json!("tls\u{7}");
        let s: Status = serde_json::from_value(v).unwrap();
        let text = render(&s, None);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text:?}"
        );
        let f = link_failure(
            s.control_plane.as_ref(),
            Duration::from_secs(1),
            Output::Redacted,
        )
        .unwrap();
        assert!(
            !f.message.contains('\u{1b}') && !f.message.contains('\u{7}'),
            "{:?}",
            f.message
        );
    }

    #[test]
    fn without_wait_the_link_state_does_not_change_the_exit_code() {
        let (api, _) = daemon(&["credential_rejected"]);
        let mut out = Vec::new();
        assert!(run_polling(&api, Output::Human, None, POLL, &mut out).is_ok());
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
