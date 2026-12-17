//! The event endpoints (spec 7.2 and 7.3 point 4, contracts C3 and C7):
//! `GET /v1/events`, `GET /v1/events/summary`, `GET /v1/events/{id}` and
//! `POST /v1/events/{id}/label`. They read the `shrike-events` store the
//! backend hands out; labelling writes the derived exceptions through
//! [`Backend::label_exceptions`](crate::Backend::label_exceptions).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hyper::body::Incoming;
use hyper::{Method, Request};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use shrike_core::{Action, FieldRef, Finding, LocationKind, Reason, TransactionId, base64};
use shrike_events::{
    ClientFilter, EventStore, Filter, Group, GroupBy, Label, LabelError, LabelException,
    PAGE_BUDGET, StoreError, StoredEvent, time,
};

use crate::backend::{Backend, LabelChange, LabelWritten, ValidationError, WriteError};
use crate::handlers::{
    IfMatch, Query, Resp, Result, allow, blocking, if_match, invalid, is_name, read_json, response,
    with_etag, write_error, write_result,
};
use crate::problem::{Problem, ProblemType};
use crate::server::State;

/// The filters of `GET /v1/events` and the summary (C3).
const FILTERS: [&str; 12] = [
    "since",
    "until",
    "site",
    "action",
    "engine",
    "reason",
    "min_score",
    "label",
    "client",
    "path",
    "flag",
    "config",
];

/// The values of the `flag` filter (C3 `FlagFilter`, the C7 flags). Only
/// these: a misspelt flag would match nothing and read as "no events".
const FLAGS: [&str; 5] = [
    "partial_parse",
    "would_block",
    "sampled",
    "body_withheld",
    "unredacted",
];

/// The values of `group_by` (C3 `GroupBy`).
const GROUP_BY: [(&str, GroupBy); 6] = [
    ("reason", GroupBy::Reason),
    ("path", GroupBy::Path),
    ("client", GroupBy::Client),
    ("site", GroupBy::Site),
    ("field", GroupBy::Field),
    ("path,field", GroupBy::PathField),
];

/// The summary's default range (C3 `getEventSummary`).
const SUMMARY_SINCE: &str = "24h";

/// Routes `/v1/events/...`; `rest` is the path after `events`.
pub(crate) async fn route(
    st: &Arc<State>,
    rest: &[&str],
    m: &Method,
    q: &Query,
    req: Request<Incoming>,
) -> Result<Resp> {
    match rest {
        [] => {
            allow(m, &[Method::GET])?;
            let mut allowed = FILTERS.to_vec();
            allowed.extend(["cursor", "limit"]);
            q.only(&allowed)?;
            list(st, q).await
        }
        ["summary"] => {
            allow(m, &[Method::GET])?;
            let mut allowed = FILTERS.to_vec();
            allowed.extend(["group_by", "limit"]);
            q.only(&allowed)?;
            summary(st, q).await
        }
        [id] => {
            allow(m, &[Method::GET])?;
            q.only(&[])?;
            let id = event_id(id)?;
            get(st, id).await
        }
        [id, "label"] => {
            allow(m, &[Method::POST])?;
            q.only(&["dry_run"])?;
            let id = event_id(id)?;
            label(st, q, id, req).await
        }
        _ => Err(Problem::not_found(format!(
            "nothing exists at /v1/events/{}",
            rest.join("/").chars().take(200).collect::<String>()
        ))),
    }
}

/// The `id` path parameter: a ULID in canonical upper-case form (C3
/// `Ulid`); lower case is a `400`.
fn event_id(s: &str) -> Result<TransactionId> {
    let canonical = s.len() == 26
        && matches!(s.as_bytes()[0], b'0'..=b'7')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)));
    let id = canonical
        .then(|| s.parse::<TransactionId>().ok())
        .flatten()
        .filter(|id| id.to_string() == s);
    id.ok_or_else(|| {
        Problem::bad_request(format!(
            "invalid path parameter id: {:?} is not a ULID in canonical upper-case form",
            s.chars().take(64).collect::<String>()
        ))
    })
}

fn store(st: &State) -> Result<Arc<EventStore>> {
    st.backend.events().ok_or_else(|| {
        Problem::internal(
            "the event store is off, so no events are kept; the daemon's log says why it could not open",
        )
    })
}

fn store_error(e: StoreError) -> Problem {
    match e {
        StoreError::BadCursor => Problem::bad_request(
            "invalid query parameter cursor: it was not issued for these filters; start again without cursor",
        ),
        StoreError::OverBudget => Problem::new(
            ProblemType::QueryTooBroad,
            "the event store could not answer within its time budget; narrow since and until, or add filters such as site or config".to_owned(),
        ),
        StoreError::Db(e) => {
            tracing::error!(error = %e, "reading the event store failed");
            Problem::internal(format!("reading the event store failed: {e}"))
        }
    }
}

fn bad(name: &str, v: &str, why: &str) -> Problem {
    Problem::bad_request(format!(
        "invalid query parameter {name}: {:?} {why}",
        v.chars().take(64).collect::<String>()
    ))
}

/// The C3 event filters, resolved against `now` (ms since the epoch).
fn filter(q: &Query, now: i64) -> Result<Filter> {
    let time_param = |name: &str| -> Result<Option<i64>> {
        q.get(name)
            .map(|v| {
                time::parse_filter(v, now).ok_or_else(|| {
                    bad(
                        name,
                        v,
                        "is not an RFC 3339 time or a duration such as 15m (units s, m, h, d)",
                    )
                })
            })
            .transpose()
    };
    let mut f = Filter {
        since_ms: time_param("since")?,
        until_ms: time_param("until")?,
        ..Filter::default()
    };
    if let Some(v) = q.get("site") {
        if !is_name(v) {
            return Err(bad("site", v, "is not a site name"));
        }
        f.site = Some(v.to_owned());
    }
    if let Some(v) = q.get("action") {
        let a = serde_json::from_value::<Action>(Value::String(v.to_owned())).map_err(|_| {
            bad(
                "action",
                v,
                "is not one of allow, block, fail_open, fail_closed",
            )
        })?;
        f.action = Some(a);
    }
    if let Some(v) = q.get("engine") {
        if !shrike_core::is_valid_engine_kind(v) {
            return Err(bad("engine", v, "is not an engine kind such as ml"));
        }
        f.engine = Some(v.to_owned());
    }
    if let Some(v) = q.get("reason") {
        if Reason::new(v.to_owned()).is_err() || v.len() > 64 {
            return Err(bad("reason", v, "is not a reason such as ml.sqli"));
        }
        f.reason = Some(v.to_owned());
    }
    if let Some(v) = q.get("min_score") {
        match v.parse::<f64>() {
            Ok(s) if (0.0..=1.0).contains(&s) => f.min_score = Some(s),
            _ => return Err(bad("min_score", v, "is not a number from 0 to 1")),
        }
    }
    if let Some(v) = q.get("label") {
        f.label =
            Some(Label::parse(v).ok_or_else(|| bad("label", v, "is not none, legit or attack"))?);
    }
    if let Some(v) = q.get("client") {
        let c = (v.len() <= 64)
            .then(|| ClientFilter::parse(v))
            .flatten()
            .ok_or_else(|| {
                bad(
                    "client",
                    v,
                    "is not an IP address or a CIDR range such as 203.0.113.0/24",
                )
            })?;
        f.client = Some(c);
    }
    if let Some(v) = q.get_bytes("path") {
        if v.is_empty() || v.len() > 2048 {
            return Err(Problem::bad_request(
                "invalid query parameter path: it must be 1 to 2048 bytes",
            ));
        }
        f.path = Some(v.to_vec());
    }
    if let Some(v) = q.get("flag") {
        if !FLAGS.contains(&v) {
            return Err(bad(
                "flag",
                v,
                &format!("is not one of {}", FLAGS.join(", ")),
            ));
        }
        f.flag = Some(v.to_owned());
    }
    if let Some(v) = q.get("config") {
        if !is_name(v) {
            return Err(bad("config", v, "is not an EngineConfig name"));
        }
        f.config = Some(v.to_owned());
    }
    Ok(f)
}

fn json_bytes(status: u16, body: Vec<u8>) -> Resp {
    response(status, "application/json", body)
}

async fn list(st: &State, q: &Query) -> Result<Resp> {
    let store = store(st)?;
    let f = filter(q, time::now_ms())?;
    let limit = q.limit()?;
    let cursor = q.get("cursor").map(str::to_owned);
    // The cursor is bound to the filters as sent: `since=1h` is the same
    // filter on every page, and the cursor keeps its first page's window.
    let sent = q.sent(&FILTERS);
    let page = blocking(move || store.list_page(&f, &sent, cursor.as_deref(), limit, PAGE_BUDGET))
        .await?
        .map_err(store_error)?;
    let mut body = b"{\"items\":[".to_vec();
    for (i, e) in page.items.iter().enumerate() {
        if i > 0 {
            body.push(b',');
        }
        body.extend(e.to_list_item_json());
    }
    body.extend(b"],\"next_cursor\":");
    body.extend(serde_json::to_vec(&page.next_cursor).unwrap_or_else(|_| b"null".to_vec()));
    body.push(b'}');
    Ok(json_bytes(200, body))
}

async fn get(st: &State, id: TransactionId) -> Result<Resp> {
    let store = store(st)?;
    let stored = blocking(move || store.get(id))
        .await?
        .map_err(store_error)?
        .ok_or_else(|| missing(id))?;
    Ok(with_etag(
        json_bytes(200, stored.event.to_json()),
        &stored.etag,
    ))
}

fn missing(id: TransactionId) -> Problem {
    Problem::not_found(format!(
        "event {id} does not exist: it was never stored, or retention deleted it"
    ))
}

async fn summary(st: &State, q: &Query) -> Result<Resp> {
    let names = GROUP_BY.map(|(n, _)| n).join(", ");
    let Some(name) = q.get("group_by") else {
        return Err(Problem::bad_request(format!(
            "query parameter group_by is required: one of {names}"
        )));
    };
    let Some(&(_, group_by)) = GROUP_BY.iter().find(|(n, _)| *n == name) else {
        return Err(bad("group_by", name, &format!("is not one of {names}")));
    };
    let store = store(st)?;
    let now = time::now_ms();
    let mut f = filter(q, now)?;
    let since = match f.since_ms {
        Some(s) => s,
        None => time::parse_filter(SUMMARY_SINCE, now).unwrap_or(now),
    };
    let until = f.until_ms.unwrap_or(now);
    f.since_ms = Some(since);
    f.until_ms = Some(until);
    let limit = q.limit()?;
    let s = blocking(move || store.summary(group_by, &f, limit))
        .await?
        .map_err(store_error)?;
    let groups: Vec<Value> = s
        .groups
        .into_iter()
        .map(|g| summary_group(group_by, g))
        .collect();
    let body = json!({
        "group_by": name,
        "since": time::format_ms(since),
        "until": time::format_ms(until),
        "total": s.total,
        "groups": groups,
        "other_count": s.other_count,
    });
    Ok(json_bytes(
        200,
        serde_json::to_vec(&body).unwrap_or_default(),
    ))
}

/// One `EventGroup` (C3): `key` (or `key_base64`) for one dimension;
/// `field` for `field`; `path` (or `path_base64`) and `field` for
/// `path,field`. Every group has `count` and `clients`.
fn summary_group(group_by: GroupBy, g: Group) -> Value {
    let mut m = Map::new();
    let mut text = |name: &str, bytes: Vec<u8>| match String::from_utf8(bytes) {
        Ok(k) => m.insert(name.into(), k.into()),
        Err(e) => m.insert(
            format!("{name}_base64"),
            base64::encode(e.as_bytes()).into(),
        ),
    };
    match group_by {
        GroupBy::Field => {}
        GroupBy::PathField => {
            text("path", g.key);
        }
        _ => {
            text("key", g.key);
        }
    }
    if matches!(group_by, GroupBy::Field | GroupBy::PathField) {
        let field = g.field.map(|f| {
            let mut o = Map::new();
            o.insert("kind".into(), f.kind.into());
            match String::from_utf8(f.name) {
                Ok(n) => o.insert("name".into(), n.into()),
                Err(e) => o.insert("name_base64".into(), base64::encode(e.as_bytes()).into()),
            };
            Value::Object(o)
        });
        m.insert("field".into(), field.unwrap_or(Value::Null));
    }
    m.insert("count".into(), g.count.into());
    m.insert("clients".into(), g.clients.into());
    Value::Object(m)
}

/// `LabelRequest` (C3), checked: the label and `create_exception`.
fn label_request(body: &Value) -> Result<(Label, bool)> {
    let Value::Object(m) = body else {
        return Err(invalid("", "the request body must be a JSON object"));
    };
    if let Some(k) = m.keys().find(|k| *k != "label" && *k != "create_exception") {
        return Err(invalid(
            &format!("/{k}"),
            format!("unknown key {k}: a label request has label and create_exception"),
        ));
    }
    let label = match m.get("label") {
        None => return Err(invalid("/label", "missing key label")),
        Some(Value::String(s)) => Label::parse(s),
        Some(_) => None,
    }
    .ok_or_else(|| invalid("/label", "label must be one of none, legit, attack"))?;
    let create = match m.get("create_exception") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(invalid(
                "/create_exception",
                "create_exception must be true or false",
            ));
        }
    };
    if create && label != Label::Legit {
        return Err(invalid(
            "/create_exception",
            "create_exception is only allowed with label legit",
        ));
    }
    Ok((label, create))
}

async fn label(st: &State, q: &Query, id: TransactionId, req: Request<Incoming>) -> Result<Resp> {
    let dry_run = q.dry_run()?;
    let cond = if_match(&req)?;
    let body = read_json(req).await?;
    let (label, create) = label_request(&body)?;
    let store = store(st)?;
    let backend = Arc::clone(&st.backend);
    let out = blocking(move || {
        label_blocking(backend.as_ref(), &store, id, label, create, &cond, dry_run)
    })
    .await??;
    Ok(json_bytes(
        200,
        serde_json::to_vec(&out).unwrap_or_default(),
    ))
}

/// What the label derives (C3 `LabelResult.exception_outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Created,
    NoFindings,
    PathNotMatchable,
    NotRequested,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Created => "created",
            Outcome::NoFindings => "no_findings",
            Outcome::PathNotMatchable => "path_not_matchable",
            Outcome::NotRequested => "not_requested",
        }
    }
}

fn precondition_failed(id: TransactionId) -> Problem {
    Problem::new(
        crate::problem::ProblemType::PreconditionFailed,
        format!("event {id} has been labelled since it was read; read it again and retry"),
    )
}

fn label_error(id: TransactionId, e: LabelError) -> Problem {
    match e {
        LabelError::NotFound => missing(id),
        LabelError::PreconditionFailed => precondition_failed(id),
        LabelError::Db(e) => {
            tracing::error!(error = %e, "storing a label failed");
            Problem::internal(format!("storing the label of event {id} failed: {e}"))
        }
    }
}

fn bookkeeping(owned: &[(String, String)]) -> Vec<LabelException> {
    owned
        .iter()
        .map(|(name, etag)| LabelException {
            name: name.clone(),
            etag: etag.clone(),
        })
        .collect()
}

/// Labels an event (C3 `labelEvent`), under the store's labelling lock so
/// two labels cannot interleave:
///
/// 1. the event is read and `If-Match` checked (`412`);
/// 2. the exception change is computed as a dry run (a `422` here leaves
///    everything as it was);
/// 3. the label is stored with the bookkeeping that change will leave;
/// 4. the exception change is committed (one revision, cause `label`);
/// 5. if that fails, the old label and bookkeeping are put back.
///
/// The one failure left half-done is a label stored without its
/// exceptions: less tuning, never less inspection.
fn label_blocking(
    backend: &dyn Backend,
    store: &EventStore,
    id: TransactionId,
    label: Label,
    create: bool,
    cond: &IfMatch,
    dry_run: bool,
) -> Result<Value> {
    let _labelling = store.labelling();
    let stored = store
        .get(id)
        .map_err(store_error)?
        .ok_or_else(|| missing(id))?;
    let matches = match cond {
        IfMatch::Absent | IfMatch::Any => true,
        IfMatch::Tags(tags) => tags.contains(&stored.etag),
    };
    if !matches {
        return Err(precondition_failed(id));
    }
    let (outcome, derived) = if create {
        derive(&stored)?
    } else {
        (Outcome::NotRequested, Vec::new())
    };
    let previous: Vec<(String, String)> = stored
        .label_exceptions
        .iter()
        .map(|e| (e.name.clone(), e.etag.clone()))
        .collect();
    let change = || LabelChange {
        derived: derived.clone(),
        previous: previous.clone(),
    };
    let planned = backend
        .label_exceptions(change(), true)
        .map_err(write_error)?;
    let written = if dry_run {
        planned
    } else {
        let check = (!matches!(cond, IfMatch::Absent)).then_some(stored.etag.as_str());
        store
            .set_label(id, label, check, &bookkeeping(&planned.owned))
            .map_err(|e| label_error(id, e))?;
        match backend.label_exceptions(change(), false) {
            Ok(w) => {
                // The configuration may have changed between the dry run
                // and the commit; the bookkeeping follows what was done.
                if w.owned != planned.owned {
                    store
                        .set_label(id, label, None, &bookkeeping(&w.owned))
                        .map_err(|e| label_error(id, e))?;
                }
                w
            }
            Err(e) => {
                restore(store, id, &stored, &previous);
                return Err(write_error(e));
            }
        }
    };
    Ok(label_response(written, outcome))
}

/// Puts back the label and bookkeeping a failed exception change had
/// replaced.
fn restore(
    store: &EventStore,
    id: TransactionId,
    stored: &StoredEvent,
    previous: &[(String, String)],
) {
    // The old label, version and bookkeeping exactly: a failed call leaves
    // the event's `ETag` as it was.
    if let Err(e) =
        store.restore_label(id, stored.event.label, &stored.etag, &bookkeeping(previous))
    {
        tracing::error!(
            event = %id,
            error = %e,
            "the exceptions of a label were not written, and putting the old label back failed"
        );
    }
}

fn label_response(written: LabelWritten, outcome: Outcome) -> Value {
    let mut out = match write_result(&written.result) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert("exception_outcome".into(), outcome.as_str().into());
    out.insert("exceptions".into(), Value::Array(written.exceptions));
    out.insert("kept_exceptions".into(), json!(written.kept));
    Value::Object(out)
}

/// Whether a stored field name is a redaction placeholder
/// (`__redacted_<n>__`, C7): the real name was not stored, so an exception
/// on it would match nothing.
fn is_placeholder(name: &[u8]) -> bool {
    name.strip_prefix(b"__redacted_")
        .and_then(|r| r.strip_suffix(b"__"))
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
}

/// Whether a stored field name is at (or within 4 bytes of) the 1024-byte
/// limit C5 cuts names to: the full name was longer, so an exception on
/// the cut name would match every name with that prefix. Redaction already
/// stores such names as placeholders; under `events.redaction: none` it
/// does not, so they are left out here too.
fn unchecked(name: &[u8]) -> bool {
    name.len() + 4 > shrike_events::redact::MAX_NAME
}

/// Whether a decoded path can be an exact `match.path` (C3 `PathMatch`):
/// UTF-8, starting with `/`, at most 2048 bytes, and without a `.` or `..`
/// segment (segments split at `/` and `\`, each cut at its first `;`).
fn matchable_path(path: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(path).ok()?;
    if !s.starts_with('/') || s.len() > 2048 {
        return None;
    }
    let dot = s
        .split(['/', '\\'])
        .map(|seg| seg.split(';').next().unwrap_or(""))
        .any(|seg| seg == "." || seg == "..");
    (!dot).then_some(s)
}

/// The location kinds a label may derive an exception for (C3 README point
/// 11). Left out: `body_raw`, which is also where a request's unsplit rest
/// goes (another media type, a parse error, the field limit), so excluding
/// it would let any later request on the path skip inspection by choosing
/// its media type. A kind added to C5 later is not derivable until it is
/// listed here.
const DERIVABLE: [LocationKind; 13] = [
    LocationKind::Path,
    LocationKind::Query,
    LocationKind::QueryName,
    LocationKind::Header,
    LocationKind::Cookie,
    LocationKind::CookieName,
    LocationKind::Form,
    LocationKind::FormName,
    LocationKind::Json,
    LocationKind::JsonName,
    LocationKind::Multipart,
    LocationKind::MultipartName,
    LocationKind::MultipartFilename,
];

/// The event's method as an exact `match.method` (C3 `ExceptionMatch`:
/// `^[A-Z]{1,16}$`), if it is one.
fn match_method(method: &[u8]) -> Option<&str> {
    let ok = (1..=16).contains(&method.len()) && method.iter().all(u8::is_ascii_uppercase);
    ok.then(|| std::str::from_utf8(method).ok()).flatten()
}

/// The exceptions a `legit` label with `create_exception` derives from an
/// event (spec 7.3 point 4, C3 `labelEvent`): one per distinct field of a
/// derivable kind named by a finding (header names folded to lower case),
/// scoped to the configs whose findings named it, on the event's method
/// and exact decoded path.
///
/// An event whose only derivable findings name fields stored as a
/// redaction placeholder (a withheld body, issue #166) is a `422`: no
/// exception can name such a field, and the only scope left without a
/// field, `skip_engine` on the path, is far broader than the operator
/// asked for. The problem says what to write by hand instead.
pub(crate) fn derive(stored: &StoredEvent) -> Result<(Outcome, Vec<Value>)> {
    let e = &stored.event;
    let mut fields: BTreeMap<(LocationKind, Vec<u8>), BTreeSet<String>> = BTreeMap::new();
    // Placeholder-named fields of derivable kinds: the configs per kind.
    let mut unnamed: BTreeMap<LocationKind, BTreeSet<String>> = BTreeMap::new();
    for d in &e.decisions {
        let Some(decision) = &d.decision else {
            continue;
        };
        for f in &decision.findings {
            let name = f.field.name();
            let kind = f.field.kind();
            if f.class != Finding::BUDGET_CLASS && is_placeholder(name) && DERIVABLE.contains(&kind)
            {
                unnamed.entry(kind).or_default().insert(d.config.clone());
            }
            if f.class == Finding::BUDGET_CLASS
                || is_placeholder(name)
                || unchecked(name)
                || !DERIVABLE.contains(&kind)
            {
                continue;
            }
            let name = if kind == LocationKind::Header {
                name.to_ascii_lowercase()
            } else {
                name.to_vec()
            };
            fields
                .entry((kind, name))
                .or_default()
                .insert(d.config.clone());
        }
    }
    let path = matchable_path(&stored.decoded_path);
    if fields.is_empty() {
        // An unmatchable path keeps `no_findings`: no exact path to offer.
        return match path {
            Some(path) if !unnamed.is_empty() => Err(names_not_stored(stored, &unnamed, path)),
            _ => Ok((Outcome::NoFindings, Vec::new())),
        };
    }
    let Some(path) = path else {
        return Ok((Outcome::PathNotMatchable, Vec::new()));
    };
    let id = e.id.to_string();
    let lower = id.to_ascii_lowercase();
    let method = match_method(&e.method);
    let derived = fields
        .into_iter()
        .filter_map(|((kind, name), configs)| {
            let hash = Sha256::digest(&name);
            let hash: String = hash[..4].iter().map(|b| format!("{b:02x}")).collect();
            let field = FieldRef::new(kind, name).ok()?;
            let mut matches = json!({
                "path": {"kind": "exact", "value": path},
                "field": field,
            });
            if let Some(m) = method {
                matches["method"] = json!(m);
            }
            Some(json!({
                "kind": "Exception",
                "name": format!("event-{lower}-{}-{hash}", kind.as_str().replace('_', "-")),
                "site": e.site,
                "configs": configs,
                "match": matches,
                "action": "exclude_field",
                "reason": format!("labelled legit from event {id}"),
                "source_event": id,
            }))
        })
        .collect();
    Ok((Outcome::Created, derived))
}

/// The `422` for an event whose findings name only fields stored as a
/// redaction placeholder (issue #166). The first error says why and what
/// to do; one more per field kind gives the exception to write by hand,
/// which needs the field's real name.
fn names_not_stored(
    stored: &StoredEvent,
    unnamed: &BTreeMap<LocationKind, BTreeSet<String>>,
    path: &str,
) -> Problem {
    let e = &stored.event;
    let id = e.id.to_string();
    let lower = id.to_ascii_lowercase();
    let method = match_method(&e.method);
    let kinds: Vec<&str> = unnamed.keys().map(|k| k.as_str()).collect();
    let mut errors = vec![ValidationError::new(
        "/create_exception",
        format!(
            "no exception can be derived from event {id}: the flagged {kinds} fields' \
             names are not stored (withheld body, or a name too long to check). Nothing \
             was changed. Label it without one (shrikectl events label {id} legit \
             --create-exception=false), then write each exception that follows to a \
             file, replace <the field's name> with the field's real name, and run \
             shrikectl apply -f FILE (or PUT /v1/exceptions/<name>).",
            kinds = kinds.join(", "),
        ),
    )];
    for (kind, configs) in unnamed {
        let mut matches = json!({
            "path": {"kind": "exact", "value": path},
            "field": {"kind": kind.as_str(), "name": "<the field's name>"},
        });
        if let Some(m) = method {
            matches["method"] = json!(m);
        }
        let name = if unnamed.len() == 1 {
            format!("event-{lower}")
        } else {
            format!("event-{lower}-{}", kind.as_str().replace('_', "-"))
        };
        let example = json!({
            "kind": "Exception",
            "name": name,
            "site": e.site,
            "configs": configs,
            "match": matches,
            "action": "exclude_field",
            "source_event": id,
        });
        errors.push(ValidationError::new(
            "/create_exception",
            format!(
                "exception {name}: write it to a file, replace <the field's name> with the \
                 field's real name, then shrikectl apply -f FILE (or PUT \
                 /v1/exceptions/{name}): {example}"
            ),
        ));
    }
    write_error(WriteError::Invalid(errors))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_must_be_canonical() {
        assert!(event_id("01JDZ3K7Q4R8S6T2V9W5X1Y0AB").is_ok());
        for bad in [
            "01jdz3k7q4r8s6t2v9w5x1y0ab",
            "81JDZ3K7Q4R8S6T2V9W5X1Y0AB",
            "01JDZ3K7Q4R8S6T2V9W5X1Y0A",
            "01JDZ3K7Q4R8S6T2V9W5X1Y0AI",
            "summary2",
            "",
        ] {
            assert!(event_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn placeholders_and_paths() {
        assert!(is_placeholder(b"__redacted_12__"));
        assert!(!is_placeholder(b"__redacted___"));
        assert!(!is_placeholder(b"password"));
        assert_eq!(matchable_path(b"/search"), Some("/search"));
        assert_eq!(matchable_path(b"/a/b;x=1/c"), Some("/a/b;x=1/c"));
        for bad in [
            &b"/health/../admin"[..],
            b"/health/..;/admin",
            b"/a\\.\\b",
            b"/a/.",
            b"relative",
            b"/\xff",
        ] {
            assert_eq!(
                matchable_path(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    fn stored(findings: Value, path: &[u8]) -> StoredEvent {
        let event = json!({
            "id": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
            "time": "2026-12-03T09:15:30.123Z",
            "site": "default",
            "client": null,
            "peer": null,
            "method": "GET",
            "target": "/search?q=1",
            "headers": [],
            "body": {"state": "none", "size_bytes": 0, "prefix_base64": ""},
            "decisions": findings,
            "action": "allow",
            "status": null,
            "enforced_by": null,
            "failure_reason": null,
            "duration_ms": 1.0,
            "revision": 7,
            "flags": [],
            "label": "none"
        });
        StoredEvent {
            event: shrike_events::Event::from_json(&serde_json::to_vec(&event).unwrap()).unwrap(),
            etag: "\"l0\"".into(),
            decoded_path: path.to_vec(),
            normaliser_version: 1,
            label_exceptions: Vec::new(),
        }
    }

    fn decision(config: &str, findings: Value) -> Value {
        json!({
            "config": config, "engine": "ml", "mode": "detect", "phase": "request_headers",
            "duration_ms": 1.0, "failure_reason": null,
            "decision": {"verdict": "block", "score": 0.9, "reason": "ml.sqli", "message": "",
                         "findings": findings, "tags": []}
        })
    }

    fn finding(kind: &str, name: &str, class: &str) -> Value {
        json!({"field": {"kind": kind, "name": name}, "class": class, "score": 0.9,
               "range": {"start": 0, "end": 1}})
    }

    #[test]
    fn exceptions_are_derived_per_field() {
        let decisions = json!([
            decision(
                "ml-a",
                json!([
                    finding("query", "q", "sqli"),
                    finding("header", "X-Token", "sqli"),
                    finding("query", "q", "xss"),
                    finding("form", "__redacted_8__", "sqli"),
                    finding("query", "skipped", "budget"),
                ])
            ),
            decision("ml-b", json!([finding("header", "x-token", "sqli")])),
            json!({"config": "ml-c", "engine": "ml", "mode": "detect", "phase": "log",
                   "duration_ms": 0.0, "failure_reason": "deadline", "decision": null}),
        ]);
        let (outcome, derived) = derive(&stored(decisions.clone(), b"/search")).unwrap();
        assert_eq!(outcome, Outcome::Created);
        let hash = |n: &[u8]| -> String {
            Sha256::digest(n)[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let base = "event-01jdz3k7q4r8s6t2v9w5x1y0ab";
        assert_eq!(
            derived,
            vec![
                json!({"kind": "Exception", "name": format!("{base}-query-{}", hash(b"q")),
                       "site": "default", "configs": ["ml-a"],
                       "match": {"path": {"kind": "exact", "value": "/search"}, "method": "GET",
                                 "field": {"kind": "query", "name": "q"}},
                       "action": "exclude_field",
                       "reason": "labelled legit from event 01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
                       "source_event": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB"}),
                json!({"kind": "Exception", "name": format!("{base}-header-{}", hash(b"x-token")),
                       "site": "default", "configs": ["ml-a", "ml-b"],
                       "match": {"path": {"kind": "exact", "value": "/search"}, "method": "GET",
                                 "field": {"kind": "header", "name": "x-token"}},
                       "action": "exclude_field",
                       "reason": "labelled legit from event 01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
                       "source_event": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB"}),
            ]
        );
        assert_eq!(hash(b"q"), "8e35c2cd", "the C3 example");
        // Kinds with `_` use `-` in the name.
        let d = json!([decision(
            "ml-a",
            json!([finding("multipart_filename", "f", "xss")])
        )]);
        let (_, derived) = derive(&stored(d, b"/up")).unwrap();
        assert!(
            derived[0]["name"]
                .as_str()
                .unwrap()
                .contains("-multipart-filename-")
        );
        assert!(derived[0]["name"].as_str().unwrap().len() <= 63);

        let (outcome, derived) = derive(&stored(decisions, b"/a/../search")).unwrap();
        assert_eq!((outcome, derived.len()), (Outcome::PathNotMatchable, 0));
        let only_budget = json!([decision("ml-a", json!([finding("query", "q", "budget")]))]);
        let (outcome, derived) = derive(&stored(only_budget, b"/search")).unwrap();
        assert_eq!((outcome, derived.len()), (Outcome::NoFindings, 0));
        let (outcome, _) = derive(&stored(json!([]), b"/a/../search")).unwrap();
        assert_eq!(outcome, Outcome::NoFindings, "no findings comes first");
    }

    #[test]
    fn body_raw_is_never_derived() {
        // `body_raw` is also where another media type, a broken body or the
        // overflow past the field limit goes: never excluded by a label.
        let only_raw = json!([decision("ml-a", json!([finding("body_raw", "", "sqli")]))]);
        let (outcome, derived) = derive(&stored(only_raw, b"/search")).unwrap();
        assert_eq!((outcome, derived.len()), (Outcome::NoFindings, 0));
        let mixed = json!([decision(
            "ml-a",
            json!([
                finding("body_raw", "", "sqli"),
                finding("cookie", "s", "xss")
            ])
        )]);
        let (outcome, derived) = derive(&stored(mixed, b"/search")).unwrap();
        assert_eq!((outcome, derived.len()), (Outcome::Created, 1));
        assert_eq!(
            derived[0]["match"]["field"],
            json!({"kind": "cookie", "name": "s"})
        );
        // Every other kind is derivable.
        for kind in LocationKind::ALL {
            assert_eq!(
                DERIVABLE.contains(&kind),
                kind != LocationKind::BodyRaw,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn names_at_the_length_limit_are_never_derived() {
        let cut = "n".repeat(1021);
        let d = json!([decision(
            "ml-a",
            json!([
                finding("json", &cut, "sqli"),
                finding("query", &"m".repeat(1020), "sqli")
            ])
        )]);
        let (outcome, derived) = derive(&stored(d, b"/search")).unwrap();
        assert_eq!((outcome, derived.len()), (Outcome::Created, 1));
        assert_eq!(derived[0]["match"]["field"]["kind"], "query");
        let only = json!([decision("ml-a", json!([finding("json", &cut, "sqli")]))]);
        assert_eq!(
            derive(&stored(only, b"/search")).unwrap().0,
            Outcome::NoFindings
        );
    }

    /// Issue #166: findings only on fields of a withheld body are a `422`
    /// that says what to write by hand; never a broad derived exception.
    #[test]
    fn withheld_fields_only_are_a_problem() {
        let only = json!([
            decision(
                "ml-a",
                json!([finding("form_name", "__redacted_3__", "sqli")])
            ),
            decision(
                "ml-b",
                json!([finding("form_name", "__redacted_3__", "xss")])
            ),
        ]);
        let p = derive(&stored(only.clone(), b"/login")).unwrap_err();
        assert_eq!(p.kind, crate::problem::ProblemType::ValidationFailed);
        let errors = p.extra["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().all(|e| e["path"] == "/create_exception"));
        let msg = errors[0]["message"].as_str().unwrap();
        for part in [
            "the flagged form_name fields' names are not stored",
            "Nothing was changed",
            "shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB legit --create-exception=false",
            "replace <the field's name> with the field's real name",
            "shrikectl apply -f FILE (or PUT /v1/exceptions/<name>)",
        ] {
            assert!(msg.contains(part), "{part}: {msg}");
        }
        // The broad `skip_engine` fallback is in docs/false-positives.md,
        // with its warning, not in the message.
        assert!(!msg.contains("skip_engine"), "{msg}");
        let example = errors[1]["message"].as_str().unwrap();
        for part in [
            "exception event-01jdz3k7q4r8s6t2v9w5x1y0ab: write it to a file",
            "shrikectl apply -f FILE (or PUT /v1/exceptions/event-01jdz3k7q4r8s6t2v9w5x1y0ab)",
            r#""configs":["ml-a","ml-b"]"#,
            r#""path":{"kind":"exact","value":"/login"}"#,
            r#""method":"GET""#,
            r#""field":{"kind":"form_name","name":"<the field's name>"}"#,
            r#""action":"exclude_field""#,
        ] {
            assert!(example.contains(part), "{part}: {example}");
        }
        // Every kind gets its own example, with the configs that flagged
        // that kind; the hint names them all.
        let kinds = json!([
            decision(
                "ml-a",
                json!([
                    finding("form_name", "__redacted_3__", "sqli"),
                    finding("json", "__redacted_40__", "sqli")
                ])
            ),
            decision(
                "ml-b",
                json!([finding("form_name", "__redacted_9__", "xss")])
            ),
        ]);
        let p = derive(&stored(kinds, b"/login")).unwrap_err();
        let errors = p.extra["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 3, "{errors:?}");
        let msg = errors[0]["message"].as_str().unwrap();
        assert!(msg.contains("the flagged form_name, json fields'"), "{msg}");
        let lower = "event-01jdz3k7q4r8s6t2v9w5x1y0ab";
        for (e, kind, configs) in [
            (&errors[1], "form_name", r#"["ml-a","ml-b"]"#),
            (&errors[2], "json", r#"["ml-a"]"#),
        ] {
            let m = e["message"].as_str().unwrap();
            let name = format!("{lower}-{}", kind.replace('_', "-"));
            assert!(
                m.contains(&format!("(or PUT /v1/exceptions/{name}):")),
                "{m}"
            );
            assert!(m.contains(&format!(r#""configs":{configs}"#)), "{m}");
            assert!(m.contains(&format!(r#""field":{{"kind":"{kind}""#)), "{m}");
        }
        // Budget and `body_raw` findings do not count as withheld fields.
        let other = json!([decision(
            "ml-a",
            json!([
                finding("form", "__redacted_3__", "budget"),
                finding("body_raw", "", "sqli")
            ])
        )]);
        assert_eq!(
            derive(&stored(other, b"/login")).unwrap().0,
            Outcome::NoFindings
        );
        // An unmatchable path still gets `no_findings`, without this
        // guidance: there is no exact path to offer. The operator can only
        // write a pattern or prefix exception by hand (docs/false-positives.md).
        assert_eq!(
            derive(&stored(only, b"/a/../login")).unwrap().0,
            Outcome::NoFindings
        );
    }

    #[test]
    fn methods_are_matched_when_they_can_be() {
        assert_eq!(match_method(b"POST"), Some("POST"));
        for m in [&b""[..], b"get", b"M-SEARCH", b"\xff", b"ABCDEFGHIJKLMNOPQ"] {
            assert_eq!(match_method(m), None, "{m:?}");
        }
    }

    #[test]
    fn label_requests() {
        assert_eq!(
            label_request(&json!({"label": "legit", "create_exception": true})).unwrap(),
            (Label::Legit, true)
        );
        assert_eq!(
            label_request(&json!({"label": "attack"})).unwrap(),
            (Label::Attack, false)
        );
        for (body, path) in [
            (json!({"label": "ct_bogus"}), "/label"),
            (json!({}), "/label"),
            (json!({"label": "legit", "extra": 1}), "/extra"),
            (
                json!({"label": "legit", "create_exception": "yes"}),
                "/create_exception",
            ),
            (
                json!({"label": "attack", "create_exception": true}),
                "/create_exception",
            ),
            (json!([1]), ""),
        ] {
            let p = label_request(&body).unwrap_err();
            assert_eq!(
                p.kind,
                crate::problem::ProblemType::ValidationFailed,
                "{body}"
            );
            let errors = p.extra["errors"].as_array().unwrap();
            assert_eq!(errors[0]["path"], path, "{body}");
        }
    }

    #[test]
    fn a_read_over_budget_is_query_too_broad() {
        let p = store_error(StoreError::OverBudget);
        assert_eq!(p.kind, ProblemType::QueryTooBroad);
        assert_eq!(p.kind.parts().1, 422);
        assert!(
            p.detail
                .contains("within its time budget; narrow since and until"),
            "{}",
            p.detail
        );
    }
}
