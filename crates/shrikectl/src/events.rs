//! `shrikectl events list | show | summary | label` (design sections 3
//! and 4): `GET /v1/events`, `GET /v1/events/{id}`,
//! `GET /v1/events/summary` and `POST /v1/events/{id}/label`.
//!
//! The human views show request data to the operator (it is their
//! terminal), with control characters escaped so that a client cannot
//! write terminal escape sequences into it. `--output redacted` shows only
//! what the WAF produced and counts (decision 0013): the rules below are
//! allow lists, and summary keys that came from a client or the
//! application become `row` numbers in the order of the human table.

use std::io::Write;

use clap::{ArgAction, Args, Subcommand};
use serde_json::{Map, Value};
use shrike_admin_client::types::{
    Decision, EngineDecision, Event, EventList, EventListItem, EventSummaryReport, Exception,
    FieldRef, Header, LabelRequest, LabelResult, LabelResultExceptionOutcome, ResourceKind,
    SocketAddress, Verdict,
};
use shrike_admin_client::{GetEventSummaryParams, LabelEventParams, ListEventsParams};

use crate::Output;
use crate::api::Api;
use crate::problem::Failure;
use crate::redact::{self, Rule};

/// `shrikectl events ...`.
#[derive(Debug, Subcommand)]
pub enum EventsCommand {
    /// List events, newest first, one page (GET /v1/events).
    List {
        #[command(flatten)]
        filters: Filters,
        /// The most events on the page (1 to 1000; the API's default is 100).
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
        /// The page to read, from the previous page's `more:` line.
        #[arg(long, value_name = "C")]
        cursor: Option<String>,
    },
    /// Show one event in full, with its headers and body (GET /v1/events/{id}).
    Show {
        /// The event id (a ULID, as `events list` prints it).
        id: String,
    },
    /// Count events by one dimension, largest group first
    /// (GET /v1/events/summary).
    Summary {
        /// What to group by.
        #[arg(long, value_name = "DIM", value_parser = ["reason", "path", "client", "site"])]
        group_by: String,
        #[command(flatten)]
        filters: Filters,
        /// The most groups to show; the rest are counted together.
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
    },
    /// Label an event; `legit` also adds exceptions for the fields that
    /// triggered (POST /v1/events/{id}/label).
    Label {
        /// The event id.
        id: String,
        /// The label.
        #[arg(value_parser = ["legit", "attack", "none"])]
        label: String,
        /// With `legit`: derive exceptions from the event's findings.
        #[arg(
            long,
            value_name = "BOOL",
            action = ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_value_t = true,
            default_missing_value = "true"
        )]
        create_exception: bool,
        /// Show what would change; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Accepted like on every write; a label asks no question.
        #[arg(long)]
        yes: bool,
    },
}

/// The filters of `GET /v1/events` and `/summary`, `_` written `-`.
#[derive(Debug, Clone, Default, Args)]
pub struct Filters {
    /// At or after: an RFC 3339 time or a duration back from now (15m, 24h, 7d).
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Before (exclusive); same formats as --since.
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    /// Only this site.
    #[arg(long, value_name = "NAME")]
    pub site: Option<String>,
    /// Only this final action.
    #[arg(long, value_name = "ACTION", value_parser = ["allow", "block", "fail_open", "fail_closed"])]
    pub action: Option<String>,
    /// Only events with a decision from this engine kind.
    #[arg(long, value_name = "KIND")]
    pub engine: Option<String>,
    /// Only events with a detecting decision of this reason (ml.sqli).
    #[arg(long, value_name = "REASON")]
    pub reason: Option<String>,
    /// Only events with a decision scored at or above this.
    #[arg(long, value_name = "SCORE")]
    pub min_score: Option<f64>,
    /// Only events with this label.
    #[arg(long, value_name = "LABEL", value_parser = ["none", "legit", "attack"])]
    pub label: Option<String>,
    /// Only this client address or CIDR range.
    #[arg(long, value_name = "ADDR")]
    pub client: Option<String>,
    /// Only targets starting with this prefix.
    #[arg(long, value_name = "PREFIX")]
    pub path: Option<String>,
}

impl Filters {
    /// The filters as `(flag, value)`, in the order of the help.
    fn flags(&self) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        let mut add = |flag, value: Option<String>| {
            if let Some(value) = value {
                v.push((flag, value));
            }
        };
        add("--since", self.since.clone());
        add("--until", self.until.clone());
        add("--site", self.site.clone());
        add("--action", self.action.clone());
        add("--engine", self.engine.clone());
        add("--reason", self.reason.clone());
        add("--min-score", self.min_score.map(|s| s.to_string()));
        add("--label", self.label.clone());
        add("--client", self.client.clone());
        add("--path", self.path.clone());
        v
    }
}

/// Runs one `events` command.
pub fn run(
    api: &Api,
    mode: Output,
    cmd: &EventsCommand,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    match cmd {
        EventsCommand::List {
            filters,
            limit,
            cursor,
        } => list(api, mode, filters, *limit, cursor.clone(), out),
        EventsCommand::Show { id } => show(api, mode, id, out),
        EventsCommand::Summary {
            group_by,
            filters,
            limit,
        } => summary(api, mode, group_by, filters, *limit, out),
        EventsCommand::Label {
            id,
            label,
            create_exception,
            dry_run,
            yes: _,
        } => label_event(api, mode, id, label, *create_exception, *dry_run, out),
    }
}

// --- Redaction rules ---------------------------------------------------------

/// What `--output redacted` shows of one engine decision: the WAF's own
/// output. Dropped: the decision `message`, `tags`, finding field names,
/// `range` and evidence.
static ENGINE_DECISION: Rule = Rule::Object(&[
    ("config", Rule::Scalar),
    ("engine", Rule::Scalar),
    ("mode", Rule::Scalar),
    ("phase", Rule::Scalar),
    ("duration_ms", Rule::Scalar),
    ("failure_reason", Rule::Scalar),
    (
        "decision",
        Rule::Object(&[
            ("verdict", Rule::Scalar),
            ("score", Rule::Scalar),
            ("reason", Rule::Scalar),
            (
                "findings",
                Rule::Array(&Rule::Object(&[
                    ("field", Rule::Object(&[("kind", Rule::Scalar)])),
                    ("class", Rule::Scalar),
                    ("score", Rule::Scalar),
                ])),
            ),
        ]),
    ),
]);

/// What `--output redacted` shows of an event (`EventListItem` and
/// `Event`). Dropped: `client`, `peer`, `method`, `target`, `status`,
/// `headers`, `body` and their `_base64` twins.
pub static EVENT: Rule = Rule::Object(&[
    ("id", Rule::Scalar),
    ("time", Rule::Scalar),
    ("site", Rule::Scalar),
    ("decisions", Rule::Array(&ENGINE_DECISION)),
    ("action", Rule::Scalar),
    ("enforced_by", Rule::Scalar),
    ("failure_reason", Rule::Scalar),
    ("duration_ms", Rule::Scalar),
    ("revision", Rule::Scalar),
    ("flags", Rule::Array(&Rule::Scalar)),
    ("label", Rule::Scalar),
]);

/// What `--output redacted` shows of `EventList`. The cursor holds times,
/// an event id and a digest of the filters, nothing from a request.
pub static EVENT_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&EVENT)),
    ("next_cursor", Rule::Scalar),
]);

/// What `--output redacted` shows of a summary besides its groups, which
/// [`redact_summary`] builds.
static SUMMARY: Rule = Rule::Object(&[
    ("group_by", Rule::Scalar),
    ("since", Rule::Scalar),
    ("until", Rule::Scalar),
    ("total", Rule::Scalar),
    ("other_count", Rule::Scalar),
]);

/// What `--output redacted` shows of an exception: `match.path.value` is
/// `{path}`, `match.field.name` `{name}`, the field hash of a derived name
/// `{h}`. Dropped: `match.method`, `reason`.
static EXCEPTION: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Map(derived_name)),
    ("origin", Rule::Scalar),
    ("site", Rule::Scalar),
    ("configs", Rule::Array(&Rule::Scalar)),
    (
        "match",
        Rule::Object(&[
            (
                "path",
                Rule::Object(&[
                    ("kind", Rule::Scalar),
                    ("value", Rule::Placeholder("{path}")),
                ]),
            ),
            (
                "field",
                Rule::Object(&[
                    ("kind", Rule::Scalar),
                    ("name", Rule::Map(field_name)),
                    ("name_base64", Rule::Map(field_name)),
                ]),
            ),
        ]),
    ),
    ("action", Rule::Scalar),
    ("source_event", Rule::Scalar),
]);

/// What `--output redacted` shows of `LabelResult`.
pub static LABEL_RESULT: Rule = Rule::Object(&[
    ("revision", Rule::Scalar),
    ("dry_run", Rule::Scalar),
    (
        "changes",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("name", Rule::Map(derived_name)),
            ("operation", Rule::Scalar),
        ])),
    ),
    ("exception_outcome", Rule::Scalar),
    ("exceptions", Rule::Array(&EXCEPTION)),
    ("kept_exceptions", Rule::Array(&Rule::Map(derived_name))),
]);

/// A resource name, with the field hash of a derived exception name
/// (`event-<id>-<kind>-<8 hex>`, a hash of the field name) replaced by
/// `{h}`: a short name could be found from its hash.
fn derived_name(v: &Value) -> Option<Value> {
    let s = v.as_str()?;
    let shown = match s.rsplit_once('-') {
        Some((head, hash))
            if s.starts_with("event-")
                && hash.len() == 8
                && hash.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            format!("{head}-{{h}}")
        }
        _ => s.to_owned(),
    };
    Some(Value::String(shown))
}

/// A field name: `{name}`, or empty for kinds without a name.
fn field_name(v: &Value) -> Option<Value> {
    let s = v.as_str()?;
    Some(Value::String(
        if s.is_empty() { "" } else { "{name}" }.into(),
    ))
}

/// Group keys that the WAF produced (a reason) or the operator named (a
/// site); every other dimension's keys came from requests.
const SHOWN_KEYS: [&str; 2] = ["reason", "site"];

/// Redacts a summary: [`SUMMARY`], then each group as its `row` (1, 2, ...
/// as in the human table) and `count`, with `key` only for
/// [`SHOWN_KEYS`].
pub fn redact_summary(value: &Value) -> Value {
    let mut out = redact::document(value, &SUMMARY);
    let show_key = value
        .get("group_by")
        .and_then(Value::as_str)
        .is_some_and(|g| SHOWN_KEYS.contains(&g));
    let groups: Vec<Value> = value
        .get("groups")
        .and_then(Value::as_array)
        .map(|groups| {
            groups
                .iter()
                .enumerate()
                .map(|(i, g)| {
                    let mut m = Map::new();
                    m.insert("row".into(), Value::from(i + 1));
                    if let Some(c) = g.get("count").filter(|c| c.is_number()) {
                        m.insert("count".into(), c.clone());
                    }
                    if let Some(k) = g.get("key").filter(|k| show_key && k.is_string()) {
                        m.insert("key".into(), k.clone());
                    }
                    Value::Object(m)
                })
                .collect()
        })
        .unwrap_or_default();
    out["groups"] = Value::Array(groups);
    out
}

// --- Commands ----------------------------------------------------------------

fn list(
    api: &Api,
    mode: Output,
    filters: &Filters,
    limit: Option<u64>,
    cursor: Option<String>,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let params = ListEventsParams {
        since: filters.since.clone(),
        until: filters.until.clone(),
        site: filters.site.clone(),
        action: parse(filters.action.as_deref())?,
        engine: filters.engine.clone(),
        reason: filters.reason.clone(),
        min_score: filters.min_score,
        label: parse(filters.label.as_deref())?,
        client: filters.client.clone(),
        path: filters.path.clone(),
        cursor,
        limit,
    };
    let page = api.call(|c| c.list_events(&params))?;
    let human = || {
        let mut text = render_list(&page.value, terminal_width());
        if let Some(next) = page.value.next_cursor.as_deref() {
            let mut args = filters.flags();
            if let Some(l) = limit {
                args.push(("--limit", l.to_string()));
            }
            args.push(("--cursor", next.to_owned()));
            text.push_str(&format!(
                "more: shrikectl events list{}\n",
                command_args(&args)
            ));
        }
        text
    };
    crate::emit(out, mode, &page.raw, &EVENT_LIST, human)
}

fn show(api: &Api, mode: Output, id: &str, out: &mut dyn Write) -> Result<(), Failure> {
    let event = api.call(|c| c.get_event(id))?;
    crate::emit(out, mode, &event.raw, &EVENT, || render_event(&event.value))
}

fn summary(
    api: &Api,
    mode: Output,
    group_by: &str,
    filters: &Filters,
    limit: Option<u64>,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let params = GetEventSummaryParams {
        since: filters.since.clone(),
        until: filters.until.clone(),
        site: filters.site.clone(),
        action: parse(filters.action.as_deref())?,
        engine: filters.engine.clone(),
        reason: filters.reason.clone(),
        min_score: filters.min_score,
        label: parse(filters.label.as_deref())?,
        client: filters.client.clone(),
        path: filters.path.clone(),
        limit,
    };
    let report = api.call(|c| c.get_event_summary(group_by, &params))?;
    if mode == Output::Redacted {
        // A body that is not JSON fails as in `emit`.
        let value: Value = serde_json::from_slice(&report.raw).map_err(|_| {
            Failure::client(
                crate::problem::ClientProblem::UnexpectedResponse,
                "shriked answered with a body that is not JSON; are shrikectl and shriked \
                 the same version?"
                    .into(),
            )
        })?;
        let _ = writeln!(out, "{}", redact_summary(&value));
        return Ok(());
    }
    crate::emit(out, mode, &report.raw, &SUMMARY, || {
        render_summary(&report.value)
    })
}

fn label_event(
    api: &Api,
    mode: Output,
    id: &str,
    label: &str,
    create_exception: bool,
    dry_run: bool,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let label = parse(Some(label))?.ok_or_else(|| Failure::usage("a label is required".into()))?;
    let body = LabelRequest {
        create_exception: create_exception && label == shrike_admin_client::types::Label::Legit,
        label,
    };
    let params = LabelEventParams {
        if_match: None,
        dry_run: dry_run.then_some(true),
    };
    let result = api.call(|c| c.label_event(id, &body, &params))?;
    let human = || render_label(id, &body.label.to_string(), &result.value);
    crate::emit(out, mode, &result.raw, &LABEL_RESULT, human)
}

/// One of the API's enums from a value clap already checked.
fn parse<T: std::str::FromStr>(s: Option<&str>) -> Result<Option<T>, Failure> {
    s.map(|s| {
        s.parse()
            .map_err(|_| Failure::usage(format!("\"{s}\" is not a valid value")))
    })
    .transpose()
}

// --- Human views -------------------------------------------------------------

/// The width to cut table lines to: `COLUMNS` when the shell exports it;
/// otherwise lines are not cut (a pipe gets them whole).
fn terminal_width() -> Option<usize> {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .filter(|&c| c >= 40)
}

/// Request data made safe for a terminal: control characters and
/// invisible format characters escaped.
fn clean(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let v: Vec<char> = if c.is_control() || is_invisible_format(c) {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            v
        })
        .collect()
}

/// Unicode format characters that reorder or hide text on a terminal:
/// bidi embeddings, overrides and isolates, zero-width characters, the
/// LRM/RLM marks and the byte order mark.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Base64 (standard alphabet, padding optional) to bytes; `None` if it is
/// not base64.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in s.bytes().filter(|&b| b != b'=') {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Text or the lossy text of base64 bytes, made safe for a terminal.
fn text_or_bytes(text: Option<&str>, base64: Option<&str>) -> String {
    match (text, base64.and_then(unbase64)) {
        (Some(t), _) => clean(t),
        (None, Some(b)) => clean(&String::from_utf8_lossy(&b)),
        (None, None) => String::new(),
    }
}

/// The decision a row shows: the one that ended the pipeline, otherwise
/// the highest-scoring detecting one (the rule of `group_by=reason`).
fn main_decision<'a>(
    decisions: &'a [EngineDecision],
    enforced_by: Option<&str>,
) -> Option<&'a Decision> {
    if let Some(by) = enforced_by {
        let found = decisions
            .iter()
            .filter(|d| d.config.as_str() == by)
            .filter_map(|d| d.decision.as_ref())
            .find(|d| d.verdict != Verdict::Pass);
        if found.is_some() {
            return found;
        }
    }
    decisions
        .iter()
        .filter_map(|d| d.decision.as_ref())
        .filter(|d| d.verdict != Verdict::Pass || !d.findings.is_empty())
        .fold(None, |best: Option<&Decision>, d| match best {
            Some(b) if *b.score >= *d.score => Some(b),
            _ => Some(d),
        })
}

/// `query q`, `path`, `header (not UTF-8)`.
fn field(f: &FieldRef) -> String {
    match (f.name.as_deref(), f.name_base64.as_deref()) {
        (Some(n), _) if !n.is_empty() => format!("{} {}", f.kind, clean(n)),
        (None, Some(b)) => format!("{} {}", f.kind, text_or_bytes(None, Some(b))),
        _ => f.kind.to_string(),
    }
}

fn address(a: &SocketAddress) -> String {
    if a.address.contains(':') {
        format!("[{}]:{}", clean(&a.address), a.port)
    } else {
        format!("{}:{}", clean(&a.address), a.port)
    }
}

/// `09:15:30Z` of an RFC 3339 UTC time; the whole string otherwise.
fn clock(time: &str) -> String {
    match time.get(11..19) {
        Some(t) if time.ends_with('Z') => format!("{t}Z"),
        _ => time.to_owned(),
    }
}

/// Table rows: columns padded to their widest cell, the last one not.
fn table(rows: &[Vec<String>], right: &[usize]) -> Vec<String> {
    let n = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..n)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    rows.iter()
        .map(|r| {
            let mut line = String::new();
            for (i, cell) in r.iter().enumerate() {
                if i + 1 == n {
                    line.push_str(cell);
                } else if right.contains(&i) {
                    line.push_str(&format!("{cell:>w$}  ", w = widths[i]));
                } else {
                    line.push_str(&format!("{cell:<w$}  ", w = widths[i]));
                }
            }
            line.trim_end().to_owned()
        })
        .collect()
}

fn cut(line: String, width: Option<usize>) -> String {
    match width {
        Some(w) if line.chars().count() > w => {
            let mut s: String = line.chars().take(w.saturating_sub(3)).collect();
            s.push_str("...");
            s
        }
        _ => line,
    }
}

/// The table of `events list` (design section 4).
fn render_list(page: &EventList, width: Option<usize>) -> String {
    let mut rows = vec![
        [
            "TIME", "ID", "SITE", "ACTION", "REASON", "SCORE", "FIELD", "TARGET",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let mut starred = false;
    for e in &page.items {
        rows.push(list_row(e, &mut starred));
    }
    let mut text: String = table(&rows, &[])
        .into_iter()
        .map(|l| cut(l, width) + "\n")
        .collect();
    if page.items.is_empty() {
        text = "no events\n".into();
    }
    if starred {
        text.push_str("* would_block: an engine in detect mode would have blocked it\n");
    }
    text
}

fn list_row(e: &EventListItem, starred: &mut bool) -> Vec<String> {
    let flag = |f: &str| e.flags.iter().any(|x| x == f);
    let mut action = e.action.to_string();
    if flag("would_block") {
        action.push('*');
        *starred = true;
    }
    let d = main_decision(&e.decisions, e.enforced_by.as_deref().map(String::as_str));
    let reason = d.map_or("-".into(), |d| d.reason.to_string());
    let score = d.map_or("-".into(), |d| format!("{:.2}", *d.score));
    let field = d
        .and_then(|d| d.findings.first())
        .map_or("-".into(), |f| field(&f.field));
    let mut target = match (&e.target, &e.target_base64) {
        (Some(t), _) => clean(t),
        (None, Some(b)) => format!("{} (not UTF-8)", text_or_bytes(None, Some(b))),
        _ => "-".into(),
    };
    if flag("sampled") {
        target.push_str(" (sampled)");
    }
    vec![
        clock(&e.time),
        e.id.to_string(),
        e.site.to_string(),
        action,
        reason,
        score,
        field,
        target,
    ]
}

/// The view of `events show`: times in RFC 3339 UTC.
fn render_event(e: &Event) -> String {
    let mut t = String::new();
    let mut line = |k: &str, v: String| t.push_str(&format!("{k:<10}{v}\n"));
    line("id", e.id.to_string());
    line("time", e.time.to_string());
    line("site", e.site.to_string());
    line("client", e.client.as_ref().map_or("-".into(), address));
    line("peer", e.peer.as_ref().map_or("-".into(), address));
    let method = text_or_bytes(e.method.as_deref(), e.method_base64.as_deref());
    let target = text_or_bytes(e.target.as_deref(), e.target_base64.as_deref());
    line("request", format!("{method} {target}"));
    let mut action = e.action.to_string();
    if let Some(s) = e.status {
        action.push_str(&format!(", status {s}"));
    }
    if let Some(by) = &e.enforced_by {
        action.push_str(&format!(", enforced by {}", by.as_str()));
    }
    if let Some(r) = &e.failure_reason {
        action.push_str(&format!(", {r}"));
    }
    line("action", action);
    if !e.flags.is_empty() {
        line(
            "flags",
            e.flags
                .iter()
                .map(|f| clean(f))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    line("label", e.label.to_string());
    line("revision", e.revision.to_string());
    line("duration", format!("{:.2} ms", *e.duration_ms));
    t.push_str("decisions\n");
    for d in &e.decisions {
        let head = format!(
            "  {} ({}, {}, {}, {:.2} ms)",
            d.config.as_str(),
            d.engine.as_str(),
            d.mode,
            d.phase,
            *d.duration_ms
        );
        match &d.decision {
            None => {
                let why = d
                    .failure_reason
                    .as_ref()
                    .map_or("no reason given".into(), ToString::to_string);
                t.push_str(&format!("{head}: no decision ({why})\n"));
            }
            Some(x) => {
                t.push_str(&format!(
                    "{head}: {} {} {}\n",
                    x.verdict,
                    *x.score,
                    x.reason.as_str()
                ));
                if !x.message.is_empty() {
                    t.push_str(&format!("    {}\n", clean(&x.message)));
                }
                for f in &x.findings {
                    t.push_str(&format!(
                        "    finding {}: {} {}, bytes {}..{}\n",
                        field(&f.field),
                        clean(&f.class),
                        *f.score,
                        f.range.start,
                        f.range.end
                    ));
                }
            }
        }
    }
    if e.decisions.is_empty() {
        t.push_str("  none\n");
    }
    t.push_str("headers\n");
    for h in &e.headers {
        t.push_str(&format!("  {}\n", header(h)));
    }
    let size = e
        .body
        .size_bytes
        .map_or("size unknown".into(), |n| format!("{n} bytes"));
    t.push_str(&format!("body      {}, {size}\n", e.body.state));
    if let Some(b) = unbase64(&e.body.prefix_base64).filter(|b| !b.is_empty()) {
        t.push_str(&format!("  {}\n", clean(&String::from_utf8_lossy(&b))));
    }
    t
}

fn header(h: &Header) -> String {
    let name = text_or_bytes(h.name.as_deref(), h.name_base64.as_deref());
    let value = match (
        h.value.as_deref(),
        h.value_base64.as_deref(),
        h.redacted_bytes,
    ) {
        (None, None, Some(n)) => format!("(redacted, {n} bytes)"),
        (v, b, _) => text_or_bytes(v, b),
    };
    format!("{name}: {value}")
}

/// The table of `events summary`: one numbered row per group, in the
/// API's order, so that `row` in the redacted view names the same line.
fn render_summary(r: &EventSummaryReport) -> String {
    let mut rows = vec![vec![
        "ROW".to_owned(),
        r.group_by.to_string().to_uppercase(),
        "COUNT".to_owned(),
    ]];
    for (i, g) in r.groups.iter().enumerate() {
        let key = match (&g.key, &g.key_base64) {
            (Some(k), _) if k.is_empty() => "(none)".to_owned(),
            (Some(k), _) => clean(k),
            (None, Some(b)) => format!("{} (not UTF-8)", text_or_bytes(None, Some(b))),
            _ => "-".to_owned(),
        };
        rows.push(vec![(i + 1).to_string(), key, g.count.to_string()]);
    }
    // COUNT last, so it is right-aligned by hand.
    let count_w = rows.iter().map(|r| r[2].len()).max().unwrap_or(0);
    for r in &mut rows[1..] {
        r[2] = format!("{:>count_w$}", r[2]);
    }
    let mut text: String = if r.groups.is_empty() {
        "no events\n".into()
    } else {
        table(&rows, &[0]).into_iter().map(|l| l + "\n").collect()
    };
    if r.other_count > 0 {
        text.push_str(&format!("other groups: {} events\n", r.other_count));
    }
    text.push_str(&format!(
        "total {} events from {} to {}\n",
        r.total,
        r.since.as_str(),
        r.until.as_str()
    ));
    text
}

/// The view of `events label` (design section 4): the label, each
/// exception created, kept or removed, the revision and the undo.
fn render_label(id: &str, label: &str, r: &LabelResult) -> String {
    let id = clean(id);
    let mut t = if r.dry_run {
        format!("event {id} would be labelled {label} (dry run)\n")
    } else {
        format!("event {id} labelled {label}\n")
    };
    let would = if r.dry_run { "would be " } else { "" };
    match r.exception_outcome {
        LabelResultExceptionOutcome::Created => {
            for e in &r.exceptions {
                t.push_str(&format!("exception {would}created: {}\n", e.name.as_str()));
                t.push_str(&format!("  {}\n", describe(e)));
            }
        }
        LabelResultExceptionOutcome::NoFindings => t.push_str(
            "no exception created: the event has no findings an exception can be made from\n",
        ),
        LabelResultExceptionOutcome::PathNotMatchable => t.push_str(
            "no exception created: the event's path has a . or .. segment or is not UTF-8, so \
             no exception could match it\n",
        ),
        LabelResultExceptionOutcome::NotRequested => {}
    }
    for c in &r.changes {
        if c.kind == ResourceKind::Exception && c.operation.to_string() == "deleted" {
            t.push_str(&format!("exception {would}removed: {}\n", c.name.as_str()));
        }
    }
    for k in &r.kept_exceptions {
        t.push_str(&format!(
            "exception kept: {} (edited since this event's label created it)\n",
            k.as_str()
        ));
    }
    t.push_str(&format!("revision {}\n", *r.revision));
    if !r.dry_run && label != "none" {
        t.push_str(&format!(
            "undo: shrikectl events label {id} none\n  \
             (none clears the label; it does not restore an earlier attack label)\n"
        ));
    }
    t
}

/// `site default, GET /search exact, field query q, exclude_field from ml-default`.
fn describe(e: &Exception) -> String {
    let mut parts = vec![format!("site {}", e.site.as_str())];
    let m = &e.match_;
    let method = m.method.as_ref().map(|x| format!("{} ", x.as_str()));
    if let Some(p) = &m.path {
        parts.push(format!(
            "{}{} {}",
            method.unwrap_or_default(),
            clean(p.value.as_str()),
            p.kind
        ));
    } else if let Some(x) = method {
        parts.push(x.trim_end().to_owned());
    }
    if let Some(f) = &m.field {
        parts.push(format!("field {}", field(f)));
    }
    let configs: Vec<&str> = e.configs.iter().map(|c| c.as_str()).collect();
    parts.push(format!("{} from {}", e.action, configs.join(", ")));
    parts.join(", ")
}

/// The arguments of a command line, each quoted for a POSIX shell when it
/// needs it.
fn command_args(args: &[(&str, String)]) -> String {
    args.iter()
        .map(|(flag, value)| format!(" {flag} {}", shell_quote(value)))
        .collect()
}

fn shell_quote(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_-./:,=@%+".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_owned()
    } else {
        format!("'{}'", clean(s).replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// An event as the contract describes it, with a canary in every
    /// field a client or the application controls, including the
    /// `_base64` twins, the decision message and tags (which only an
    /// engine fills, but which are not on the allow list) and the
    /// evidence. Base64 canaries all start with `Q0FOQVJZ` ("CANARY").
    fn event() -> Value {
        json!({
            "id": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
            "time": "2026-12-03T09:15:30.123Z",
            "site": "default",
            "client": {"address": "203.0.113.250", "port": 51544},
            "peer": {"address": "2001:db8::cafe", "port": 40122},
            "method_base64": "Q0FOQVJZLW1ldGhvZA==",
            "target_base64": "Q0FOQVJZLXRhcmdldA==",
            "headers": [
                {"name": "X-CANARY-name", "value": "CANARY-value"},
                {"name_base64": "Q0FOQVJZLWhuYW1l", "value_base64": "Q0FOQVJZLWh2YWw="},
                {"name": "Cookie", "value": null, "redacted_bytes": 41}
            ],
            "body": {"state": "complete", "size_bytes": 11, "prefix_base64": "Q0FOQVJZLWJvZHk="},
            "decisions": [{
                "config": "ml-default", "engine": "ml", "mode": "detect",
                "phase": "request_headers", "duration_ms": 1.84, "failure_reason": null,
                "decision": {
                    "verdict": "block", "score": 0.97, "reason": "ml.sqli",
                    "message": "SQL injection near CANARY-message",
                    "findings": [
                        {"field": {"kind": "query", "name": "CANARY-qname"}, "class": "sqli",
                         "score": 0.97, "range": {"start": 0, "end": 11}},
                        {"field": {"kind": "json", "name_base64": "Q0FOQVJZLWZuYW1l"}, "class": "sqli",
                         "score": 0.9, "range": {"start": 3, "end": 7},
                         "evidence_base64": "Q0FOQVJZLWV2aWRlbmNl", "evidence_offset": 0}
                    ],
                    "tags": ["CANARY-tag"]
                }
            }, {
                "config": "crs", "engine": "noop", "mode": "block",
                "phase": "request_headers", "duration_ms": 0.1, "failure_reason": "deadline",
                "decision": null
            }],
            "action": "block", "status": 418, "enforced_by": "ml-default",
            "failure_reason": null, "duration_ms": 2.31, "revision": 7,
            "flags": ["would_block"], "label": "none",
            "future_field": "CANARY-future"
        })
    }

    fn label_result() -> Value {
        json!({
            "revision": 9, "dry_run": false,
            "changes": [
                {"kind": "Exception", "name": "event-01jdz3k7q4r8s6t2v9w5x1y0ab-query-6b86b273", "operation": "created"},
                {"kind": "Exception", "name": "event-01jdz3k7q4r8s6t2v9w5x1y0ab-json-0badf00d", "operation": "deleted"}
            ],
            "exception_outcome": "created",
            "exceptions": [{
                "kind": "Exception", "name": "event-01jdz3k7q4r8s6t2v9w5x1y0ab-query-6b86b273",
                "origin": "api", "site": "default", "configs": ["ml-default"],
                "match": {
                    "path": {"kind": "exact", "value": "/CANARY-path"},
                    "method": "CANARYMETHOD",
                    "field": {"kind": "query", "name": "CANARY-field"}
                },
                "action": "exclude_field",
                "reason": "labelled legit from event CANARY-reason",
                "source_event": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB"
            }, {
                "kind": "Exception", "name": "event-01jdz3k7q4r8s6t2v9w5x1y0ab-json-0badf00d",
                "site": "default", "configs": ["ml-default"],
                "match": {"path": {"kind": "exact", "value": "/x"},
                          "field": {"kind": "json", "name_base64": "Q0FOQVJZLXhuYW1l"}},
                "action": "exclude_field"
            }],
            "kept_exceptions": ["event-01jdz3k7q4r8s6t2v9w5x1y0ab-cookie-12345678"]
        })
    }

    fn assert_clean(v: &Value) {
        let text = v.to_string();
        for canary in [
            "CANARY",
            "Q0FOQVJZ",
            "203.0.113.250",
            "51544",
            "2001:db8",
            "40122",
            "418",
            "6b86b273",
            "0badf00d",
            "12345678",
        ] {
            assert!(!text.contains(canary), "{canary} in {text}");
        }
        assert_eq!(v["redacted"], true);
    }

    #[test]
    fn the_fixtures_follow_the_contract() {
        // The generated types are the contract's schemas (decision 0010).
        serde_json::from_value::<Event>(event()).unwrap();
        serde_json::from_value::<EventListItem>(event()).unwrap();
        serde_json::from_value::<LabelResult>(label_result()).unwrap();
    }

    #[test]
    fn a_redacted_event_keeps_only_what_the_waf_produced() {
        let r = redact::document(&event(), &EVENT);
        assert_clean(&r);
        assert_eq!(
            r,
            json!({
                "id": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB", "time": "2026-12-03T09:15:30.123Z",
                "site": "default", "action": "block", "enforced_by": "ml-default",
                "failure_reason": null, "duration_ms": 2.31, "revision": 7,
                "flags": ["would_block"], "label": "none", "redacted": true,
                "decisions": [{
                    "config": "ml-default", "engine": "ml", "mode": "detect",
                    "phase": "request_headers", "duration_ms": 1.84, "failure_reason": null,
                    "decision": {"verdict": "block", "score": 0.97, "reason": "ml.sqli",
                        "findings": [
                            {"field": {"kind": "query"}, "class": "sqli", "score": 0.97},
                            {"field": {"kind": "json"}, "class": "sqli", "score": 0.9}
                        ]}
                }, {
                    "config": "crs", "engine": "noop", "mode": "block",
                    "phase": "request_headers", "duration_ms": 0.1, "failure_reason": "deadline"
                }]
            })
        );
        let list = json!({"items": [event()], "next_cursor": "eyJ0IjoxfQ"});
        let r = redact::document(&list, &EVENT_LIST);
        assert_clean(&r);
        assert_eq!(r["next_cursor"], "eyJ0IjoxfQ");
    }

    #[test]
    fn a_redacted_label_shows_placeholders() {
        let r = redact::document(&label_result(), &LABEL_RESULT);
        assert_clean(&r);
        let e = &r["exceptions"][0];
        assert_eq!(e["name"], "event-01jdz3k7q4r8s6t2v9w5x1y0ab-query-{h}");
        assert_eq!(
            e["match"],
            json!({"path": {"kind": "exact", "value": "{path}"},
                   "field": {"kind": "query", "name": "{name}"}})
        );
        assert_eq!(
            r["exceptions"][1]["match"]["field"],
            json!({"kind": "json", "name_base64": "{name}"})
        );
        assert_eq!(r["changes"][1]["operation"], "deleted");
        assert_eq!(
            r["kept_exceptions"],
            json!(["event-01jdz3k7q4r8s6t2v9w5x1y0ab-cookie-{h}"])
        );
        // An operator's own name is a config name, shown as is.
        assert_eq!(
            derived_name(&json!("allow-search")),
            Some(json!("allow-search"))
        );
        assert_eq!(derived_name(&json!("event-x-y")), Some(json!("event-x-y")));
    }

    #[test]
    fn a_redacted_summary_numbers_request_keys() {
        let report = |by: &str| {
            json!({"group_by": by, "since": "2026-12-02T09:20:00.000Z",
                   "until": "2026-12-03T09:20:00.000Z", "total": 5,
                   "groups": [{"key": "CANARY-1", "count": 3}, {"key_base64": "Q0FOQVJZLWtleQ==", "count": 1}],
                   "other_count": 1})
        };
        for by in ["path", "client", "field", "something-new"] {
            let r = redact_summary(&report(by));
            assert_clean(&r);
            assert_eq!(
                r["groups"],
                json!([{"row": 1, "count": 3}, {"row": 2, "count": 1}])
            );
            assert_eq!(
                (r["total"].clone(), r["other_count"].clone()),
                (json!(5), json!(1))
            );
        }
        let r = redact_summary(
            &json!({"group_by": "reason", "groups": [{"key": "ml.sqli", "count": 3}]}),
        );
        assert_eq!(
            r["groups"],
            json!([{"row": 1, "count": 3, "key": "ml.sqli"}])
        );
        assert_eq!(
            redact_summary(&json!("garbage")),
            json!({"redacted": true, "groups": []})
        );
    }

    #[test]
    fn human_views_escape_control_characters() {
        let mut e = event();
        e["target"] = json!("/a\u{1b}[2Jb");
        e.as_object_mut().unwrap().remove("target_base64");
        let item: EventListItem = serde_json::from_value(e.clone()).unwrap();
        let page = EventList {
            items: vec![item],
            next_cursor: shrike_admin_client::types::NextCursor(None),
        };
        let text = render_list(&page, None);
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains(r"/a\u{1b}[2Jb"), "{text}");
        assert!(text.contains("allow*") || text.contains("block*"), "{text}");
        assert!(
            text.contains("ml.sqli  0.97   query CANARY-qname"),
            "{text}"
        );
        assert!(text.ends_with("* would_block: an engine in detect mode would have blocked it\n"));
        let cut_text = render_list(&page, Some(60));
        assert!(
            cut_text
                .lines()
                .filter(|l| !l.starts_with('*'))
                .all(|l| l.chars().count() <= 60),
            "{cut_text}"
        );

        let full: Event = serde_json::from_value(event()).unwrap();
        let text = render_event(&full);
        assert!(
            text.contains("request   CANARY-method CANARY-target\n"),
            "{text}"
        );
        assert!(
            text.contains("peer      [2001:db8::cafe]:40122\n"),
            "{text}"
        );
        assert!(text.contains("  CANARY-hname: CANARY-hval\n"), "{text}");
        assert!(text.contains("  Cookie: (redacted, 41 bytes)\n"), "{text}");
        assert!(
            text.contains("body      complete, 11 bytes\n  CANARY-body\n"),
            "{text}"
        );
        assert!(
            text.contains("crs (noop, block, request_headers, 0.10 ms): no decision (deadline)"),
            "{text}"
        );
    }

    #[test]
    fn label_view_shows_exceptions_and_undo() {
        let r: LabelResult = serde_json::from_value(label_result()).unwrap();
        let text = render_label("01JDZ3K7Q4R8S6T2V9W5X1Y0AB", "legit", &r);
        assert_eq!(
            text,
            "event 01JDZ3K7Q4R8S6T2V9W5X1Y0AB labelled legit\n\
             exception created: event-01jdz3k7q4r8s6t2v9w5x1y0ab-query-6b86b273\n\
             \x20 site default, CANARYMETHOD /CANARY-path exact, field query CANARY-field, exclude_field from ml-default\n\
             exception created: event-01jdz3k7q4r8s6t2v9w5x1y0ab-json-0badf00d\n\
             \x20 site default, /x exact, field json CANARY-xname, exclude_field from ml-default\n\
             exception removed: event-01jdz3k7q4r8s6t2v9w5x1y0ab-json-0badf00d\n\
             exception kept: event-01jdz3k7q4r8s6t2v9w5x1y0ab-cookie-12345678 (edited since this event's label created it)\n\
             revision 9\n\
             undo: shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB none\n\
             \x20 (none clears the label; it does not restore an earlier attack label)\n"
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(
            clean("a\u{202E}b\u{200B}c\u{2066}d\u{FEFF}e\u{1b}f é"),
            "a\\u{202e}b\\u{200b}c\\u{2066}d\\u{feff}e\\u{1b}f é"
        );
        assert_eq!(unbase64("Q0FOQVJZLWtleQ==").unwrap(), b"CANARY-key");
        assert_eq!(unbase64("").unwrap(), b"");
        assert!(unbase64("not base64!").is_none());
        assert_eq!(shell_quote("/search"), "/search");
        assert_eq!(shell_quote("a b'c"), r"'a b'\''c'");
        assert_eq!(clock("2026-12-03T09:15:30.123Z"), "09:15:30Z");
        let f = Filters {
            since: Some("1h".into()),
            min_score: Some(0.8),
            path: Some("/a b".into()),
            ..Filters::default()
        };
        assert_eq!(
            command_args(&f.flags()),
            " --since 1h --min-score 0.8 --path '/a b'"
        );
    }
}
