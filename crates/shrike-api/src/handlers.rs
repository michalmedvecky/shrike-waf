//! Request handling: the forgery checks, authentication, routing, and one
//! function per operation of C3 (the event operations are in `events.rs`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shrike_core::{ArtifactRef, is_valid_engine_kind};
use tokio::io::AsyncWriteExt;

use crate::artifacts::{MAX_UPLOAD_BYTES, Meta};
use crate::auth::{bearer, check_host, constant_time_eq, hex};
use crate::backend::{Kind, Operation, Precondition, Stored, WriteError, WriteResult};
use crate::metrics::{self, Encoder};
use crate::problem::{Problem, ProblemType};
use crate::process;
use crate::server::{Auth, State};

/// The largest JSON request body (C3: 1 MiB).
pub const MAX_JSON_BYTES: usize = 1 << 20;
/// The longest a client may pause while sending a body.
const BODY_IDLE: Duration = Duration::from_secs(30);
/// The default and largest page size (C3 `Limit`).
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;

pub(crate) type Resp = Response<Full<Bytes>>;
pub(crate) type Result<T> = std::result::Result<T, Problem>;

/// Handles one request. Never fails: every error is a problem response.
pub(crate) async fn handle(st: Arc<State>, req: Request<Incoming>, peer: SocketAddr) -> Resp {
    match route(&st, req, peer).await {
        Ok(r) => r,
        Err(p) => problem(&p),
    }
}

// --- Responses --------------------------------------------------------------

/// `204`: no body and no `Content-Type`.
fn no_content() -> Resp {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::NO_CONTENT;
    r
}

pub(crate) fn response(status: u16, content_type: &str, body: Vec<u8>) -> Resp {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if let Ok(v) = HeaderValue::from_str(content_type) {
        r.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) fn json_response(status: u16, v: &Value) -> Resp {
    let body = serde_json::to_vec(v).unwrap_or_default();
    response(status, "application/json", body)
}

pub(crate) fn with_etag(mut r: Resp, etag: &str) -> Resp {
    if let Ok(v) = HeaderValue::from_str(etag) {
        r.headers_mut().insert(header::ETAG, v);
    }
    r
}

fn problem(p: &Problem) -> Resp {
    let body = serde_json::to_vec(&p.body()).unwrap_or_default();
    let mut r = response(p.kind.status(), "application/problem+json", body);
    for (name, value) in &p.headers {
        if let Ok(v) = HeaderValue::from_str(value) {
            r.headers_mut().insert(*name, v);
        }
    }
    r
}

pub(crate) fn write_result(r: &WriteResult) -> Value {
    serde_json::to_value(r).unwrap_or(Value::Null)
}

pub(crate) fn write_error(e: WriteError) -> Problem {
    match e {
        WriteError::Invalid(errors) => {
            let n = errors.len();
            let mut detail = format!(
                "{n} error{} in the change set; nothing was changed",
                if n == 1 { "" } else { "s" }
            );
            if let Some(first) = errors.first() {
                detail.push_str(": ");
                if !first.path.is_empty() {
                    detail.push_str(&first.path);
                    detail.push_str(": ");
                }
                detail.push_str(&first.message);
            }
            Problem::new(ProblemType::ValidationFailed, detail).with(
                "errors",
                serde_json::to_value(&errors).unwrap_or(Value::Null),
            )
        }
        WriteError::ReadOnly {
            kind,
            name,
            control_plane: Some((url, config_set)),
            ..
        } => Problem::new(
            ProblemType::ReadOnly,
            format!(
                "{kind} {name:?} is managed by the control plane {url} (config set {config_set}): change it there"
            ),
        )
        .with(
            "control_plane",
            json!({"url": url, "config_set": config_set}),
        ),
        WriteError::ReadOnly {
            kind, name, file, ..
        } => {
            let mut p = Problem::new(
                ProblemType::ReadOnly,
                match &file {
                    Some(f) => {
                        format!("{kind} {name:?} is defined in {f}; edit the file and reload")
                    }
                    None => format!(
                        "{kind} {name:?} is defined in a file under resources_dir; edit the file and reload"
                    ),
                },
            );
            if let Some(f) = file {
                p = p.with("file", f);
            }
            p
        }
        WriteError::NotFound(detail) => Problem::not_found(detail),
        WriteError::InUse {
            kind,
            name,
            referrers,
        } => {
            let used_by: Vec<String> = referrers
                .iter()
                .map(|(k, n)| format!("{k} {n:?}"))
                .collect();
            let list: Vec<Value> = referrers
                .iter()
                .map(|(k, n)| json!({"kind": k.as_str(), "name": n}))
                .collect();
            Problem::new(
                ProblemType::InUse,
                format!(
                    "cannot delete {kind} {name:?}: used by {}",
                    used_by.join(", ")
                ),
            )
            .with("referrers", list)
        }
        WriteError::PreconditionFailed(detail) => {
            Problem::new(ProblemType::PreconditionFailed, detail)
        }
        WriteError::Internal(detail) => Problem::internal(detail),
    }
}

pub(crate) async fn blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Problem::internal(format!("the request failed: {e}")))
}

// --- Request parts ----------------------------------------------------------

/// The query string, decoded, with every parameter used at most once.
/// Values are bytes: only the parameters in [`BYTE_PARAMS`] may be other
/// than UTF-8 ([`Query::only`] refuses the rest).
pub(crate) struct Query(Vec<(String, Vec<u8>)>);

/// Query parameters whose value may be any bytes: the event `path` filter
/// compares stored bytes, so a non-UTF-8 prefix is sent percent-encoded
/// (C3 `PathFilter`).
const BYTE_PARAMS: &[&str] = &["path"];

/// Percent-decodes `s` once. `%` must be followed by two hex digits, else
/// `None` (`u8::from_str_radix` alone would take `%+1` as byte 1). With
/// `plus_is_space`, `+` is a space (query strings); in a path it is a `+`.
/// The one decoder for both query strings and path segments.
fn percent_decode(s: &str, plus_is_space: bool) -> Option<Vec<u8>> {
    fn hex(c: u8) -> Option<u8> {
        (c as char).to_digit(16).map(|d| d as u8)
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = hex(*b.get(i + 1)?)?;
                let lo = hex(*b.get(i + 2)?)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The path split at `/`, then each segment percent-decoded (C3 "Path
/// parameters"). Splitting comes first, so an encoded `/` (`%2F`) cannot
/// make a new segment: a segment that decodes to `/` is refused, like an
/// invalid escape, a NUL byte or bytes that are not UTF-8 (all `400`).
/// `+` stays `+`: it means a space only in a query string.
fn path_segments(path: &str) -> Result<Vec<String>> {
    path.strip_prefix('/')
        .unwrap_or("")
        .split('/')
        .map(|seg| {
            if !seg.contains('%') {
                return Ok(seg.to_owned());
            }
            let out = percent_decode(seg, false)
                .ok_or_else(|| bad_segment(seg, "has an invalid percent escape"))?;
            if out.contains(&b'/') {
                return Err(bad_segment(seg, "decodes to a / inside one segment"));
            }
            if out.contains(&0) {
                return Err(bad_segment(seg, "decodes to a NUL byte"));
            }
            String::from_utf8(out).map_err(|_| bad_segment(seg, "does not decode to UTF-8"))
        })
        .collect()
}

fn bad_segment(seg: &str, why: &str) -> Problem {
    Problem::bad_request(format!(
        "invalid path segment {:?}: it {why}; path segments are percent-decoded once",
        seg.chars().take(64).collect::<String>()
    ))
}

impl Query {
    fn parse(q: Option<&str>) -> Result<Self> {
        let mut pairs: Vec<(String, Vec<u8>)> = Vec::new();
        for part in q.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let k = percent_decode(k, true).and_then(|k| String::from_utf8(k).ok());
            let (Some(k), Some(v)) = (k, percent_decode(v, true)) else {
                return Err(Problem::bad_request(
                    "the query string is not valid percent-encoded UTF-8",
                ));
            };
            if pairs.iter().any(|(p, _)| *p == k) {
                return Err(Problem::bad_request(format!(
                    "query parameter {k} is given twice"
                )));
            }
            pairs.push((k, v));
        }
        Ok(Query(pairs))
    }

    /// Fails on any parameter not in `allowed`, and on a value that is not
    /// UTF-8 for a parameter that needs text.
    pub(crate) fn only(&self, allowed: &[&str]) -> Result<()> {
        if let Some((k, _)) = self
            .0
            .iter()
            .find(|(k, v)| !BYTE_PARAMS.contains(&k.as_str()) && std::str::from_utf8(v).is_err())
        {
            return Err(Problem::bad_request(format!(
                "query parameter {k} is not valid percent-encoded UTF-8"
            )));
        }
        if let Some((k, _)) = self.0.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
            let expected = if allowed.is_empty() {
                "this operation takes none".to_owned()
            } else {
                format!("expected {}", allowed.join(", "))
            };
            return Err(Problem::bad_request(format!(
                "unknown query parameter {k:?}: {expected}"
            )));
        }
        Ok(())
    }

    /// A text parameter; call [`Query::only`] first, which refuses values
    /// that are not UTF-8.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.get_bytes(name)
            .map(|v| std::str::from_utf8(v).unwrap_or(""))
    }

    /// The parameters in `names` as sent, in a fixed order: what a cursor
    /// is bound to.
    pub(crate) fn sent(&self, names: &[&str]) -> String {
        let mut v: Vec<&(String, Vec<u8>)> = self
            .0
            .iter()
            .filter(|(k, _)| names.contains(&k.as_str()))
            .collect();
        v.sort();
        format!("{v:?}")
    }

    /// A parameter's bytes.
    pub(crate) fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_slice())
    }

    pub(crate) fn dry_run(&self) -> Result<bool> {
        match self.get("dry_run") {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(v) => Err(Problem::bad_request(format!(
                "invalid query parameter dry_run: {v:?} is not true or false"
            ))),
        }
    }

    pub(crate) fn limit(&self) -> Result<usize> {
        let Some(v) = self.get("limit") else {
            return Ok(DEFAULT_LIMIT);
        };
        match v.parse::<u64>() {
            Ok(n) if n > MAX_LIMIT as u64 => Err(Problem::bad_request(format!(
                "invalid query parameter limit: {n} is above the maximum {MAX_LIMIT}"
            ))),
            Ok(n) if n >= 1 => Ok(n as usize),
            _ => Err(Problem::bad_request(format!(
                "invalid query parameter limit: {v:?} is not a number from 1 to {MAX_LIMIT}"
            ))),
        }
    }
}

/// One page of `items`, which are ordered by their keys (increasing, or
/// decreasing when `descending`). The cursor is the endpoint's tag and the
/// last key returned, hex-encoded: opaque to clients, and a cursor of
/// another endpoint is a `400`.
fn page(items: Vec<(String, Value)>, q: &Query, tag: &str, descending: bool) -> Result<Value> {
    let limit = q.limit()?;
    let after = match q.get("cursor") {
        None => None,
        Some(c) => Some(parse_cursor(c, tag).ok_or_else(|| {
            Problem::bad_request(format!(
                "invalid query parameter cursor: {:?} was not issued for this list; start again without cursor",
                c.chars().take(64).collect::<String>()
            ))
        })?),
    };
    let mut rest = items.into_iter().filter(|(k, _)| match &after {
        None => true,
        Some(a) if descending => k < a,
        Some(a) => k > a,
    });
    let mut out = Vec::new();
    let mut last = None;
    for (k, v) in rest.by_ref().take(limit) {
        out.push(v);
        last = Some(k);
    }
    let next = match (rest.next(), last) {
        (Some(_), Some(k)) => Value::String(format!("{tag}.{}", hex(k.as_bytes()))),
        _ => Value::Null,
    };
    Ok(json!({"items": out, "next_cursor": next}))
}

fn parse_cursor(c: &str, tag: &str) -> Option<String> {
    let (t, h) = c.split_once('.')?;
    if t != tag || h.is_empty() || h.len() % 2 != 0 {
        return None;
    }
    let bytes = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

/// RFC 1123 label (C3 `Name`).
pub(crate) fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn name_param(s: &str, what: &str) -> Result<String> {
    if is_name(s) {
        Ok(s.to_owned())
    } else {
        Err(Problem::bad_request(format!(
            "invalid path parameter {what}: {:?} is not an RFC 1123 label (lowercase letters, digits and -, at most 63)",
            s.chars().take(80).collect::<String>()
        )))
    }
}

fn revision_param(s: &str) -> Result<u64> {
    match s.parse::<u64>() {
        Ok(n) if n >= 1 && s.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
        _ => Err(Problem::bad_request(format!(
            "invalid path parameter revision: {:?} is not a revision number (1 or more)",
            s.chars().take(40).collect::<String>()
        ))),
    }
}

/// The strong ETag of a stored resource (C3): a hash of its stored content,
/// `origin` excluded, so it is stable across restarts and revisions.
pub(crate) fn etag(value: &Value) -> String {
    let mut v = value.clone();
    if let Value::Object(m) = &mut v {
        m.remove("origin");
    }
    let bytes = serde_json::to_vec(&v).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    format!("\"{}\"", hex(&digest[..16]))
}

pub(crate) enum IfMatch {
    Absent,
    Any,
    Tags(Vec<String>),
}

pub(crate) fn if_match(req: &Request<Incoming>) -> Result<IfMatch> {
    let Some(v) = req.headers().get(header::IF_MATCH) else {
        return Ok(IfMatch::Absent);
    };
    let v = v
        .to_str()
        .map_err(|_| Problem::bad_request("If-Match is not ASCII"))?
        .trim();
    if v == "*" {
        return Ok(IfMatch::Any);
    }
    Ok(IfMatch::Tags(
        v.split(',').map(|t| t.trim().to_owned()).collect(),
    ))
}

/// `true` when `If-None-Match: *` was sent.
fn if_none_match(req: &Request<Incoming>) -> Result<bool> {
    match req.headers().get(header::IF_NONE_MATCH) {
        None => Ok(false),
        Some(v) if v.as_bytes().trim_ascii() == b"*" => Ok(true),
        Some(_) => Err(Problem::bad_request(
            "If-None-Match accepts only * (create only)",
        )),
    }
}

/// Checks `If-None-Match: *` (`create_only`) and `If-Match` against the
/// current resource; `Err` is the `412` detail. Runs inside the backend's
/// write lock, as a [`Precondition`].
fn check_preconditions(
    cond: &IfMatch,
    create_only: bool,
    current: Option<&Value>,
    what: &str,
) -> std::result::Result<(), String> {
    if create_only && current.is_some() {
        return Err(format!(
            "{what} already exists; import it or choose another name"
        ));
    }
    let ok = match (cond, current) {
        (IfMatch::Absent, _) => true,
        (IfMatch::Any, c) => c.is_some(),
        (IfMatch::Tags(_), None) => false,
        (IfMatch::Tags(tags), Some(c)) => tags.contains(&etag(c)),
    };
    if ok {
        Ok(())
    } else if current.is_none() {
        Err(format!(
            "{what} does not exist, so If-Match cannot match; read it again and retry"
        ))
    } else {
        Err(format!(
            "{what} has changed since it was read; read it again and retry"
        ))
    }
}

fn content_type_is(req: &Request<Incoming>, want: &str) -> Result<()> {
    let got = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
    match got {
        Some(t) if t == want => Ok(()),
        Some(t) => Err(Problem::new(
            ProblemType::UnsupportedMediaType,
            format!(
                "Content-Type {} is not accepted here: send {want}",
                t.chars().take(80).collect::<String>()
            ),
        )),
        None => Err(Problem::new(
            ProblemType::UnsupportedMediaType,
            format!("the request has no Content-Type: send {want}"),
        )),
    }
}

fn too_large(limit: u64) -> Problem {
    Problem::new(
        ProblemType::PayloadTooLarge,
        format!("request body is larger than {limit} bytes"),
    )
}

fn content_length(req: &Request<Incoming>) -> Option<u64> {
    req.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// Reads a JSON body of at most 1 MiB.
pub(crate) async fn read_json(req: Request<Incoming>) -> Result<Value> {
    content_type_is(&req, "application/json")?;
    if content_length(&req).is_some_and(|n| n > MAX_JSON_BYTES as u64) {
        return Err(too_large(MAX_JSON_BYTES as u64));
    }
    let body = Limited::new(req.into_body(), MAX_JSON_BYTES);
    let collected = tokio::time::timeout(BODY_IDLE, body.collect())
        .await
        .map_err(|_| Problem::bad_request("the request body did not arrive in time"))?;
    let bytes = match collected {
        Ok(c) => c.to_bytes(),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => {
            return Err(too_large(MAX_JSON_BYTES as u64));
        }
        Err(e) => {
            return Err(Problem::bad_request(format!(
                "cannot read the request body: {e}"
            )));
        }
    };
    serde_json::from_slice(&bytes)
        .map_err(|e| Problem::bad_request(format!("the request body is not valid JSON: {e}")))
}

pub(crate) fn invalid(path: &str, message: impl Into<String>) -> Problem {
    write_error(WriteError::Invalid(vec![
        crate::backend::ValidationError::new(path, message),
    ]))
}

/// RFC 3339 in UTC with milliseconds (conventions "Units and time").
pub(crate) fn format_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

// --- Routing ----------------------------------------------------------------

pub(crate) fn method_not_allowed(allowed: &[Method]) -> Problem {
    let list: Vec<&str> = allowed.iter().map(Method::as_str).collect();
    Problem::new(
        ProblemType::MethodNotAllowed,
        format!("this path accepts {}", list.join(", ")),
    )
    .header("allow", list.join(", "))
}

fn forgery_check(st: &State, req: &Request<Incoming>) -> Result<()> {
    if req.headers().contains_key(header::ORIGIN) {
        return Err(Problem::new(
            ProblemType::ForbiddenOrigin,
            "request has an Origin header: the admin API refuses browser cross-origin requests",
        ));
    }
    if st.addr.ip().is_loopback() {
        let host = req.headers().get(header::HOST).map(HeaderValue::as_bytes);
        if let Some(detail) = check_host(host, st.addr) {
            return Err(Problem::new(ProblemType::ForbiddenOrigin, detail));
        }
    }
    Ok(())
}

/// Checks the bearer token. Failures are logged with the peer address so
/// an operator can find the client; refusals by the rate limit are logged
/// at most once per second, with their count, so a client cannot flood
/// the log.
fn authenticate(st: &State, req: &Request<Incoming>, peer: SocketAddr) -> Result<()> {
    let Auth::Token(token) = &st.auth else {
        return Ok(());
    };
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| bearer(v.as_bytes()))
        .is_some_and(|t| constant_time_eq(t, token.as_bytes()));
    if ok {
        return Ok(());
    }
    if !st.limiter.take() {
        if let Some(refused) = st.limiter.note_refused() {
            tracing::warn!(
                peer = %peer,
                refused,
                "admin API: failed authentication rate limited"
            );
        }
        return Err(Problem::new(
            ProblemType::RateLimited,
            "too many failed authentication attempts; retry after 1 second",
        )
        .header("retry-after", "1"));
    }
    tracing::warn!(peer = %peer, "admin API: failed authentication");
    Err(Problem::new(
        ProblemType::Unauthorized,
        "missing or invalid bearer token: send Authorization: Bearer <token> with the token from api.token_file",
    )
    .header("www-authenticate", "Bearer"))
}

async fn route(st: &Arc<State>, req: Request<Incoming>, peer: SocketAddr) -> Result<Resp> {
    forgery_check(st, &req)?;
    let path = req.uri().path().to_owned();
    let public = st.metrics_public && (path == "/healthz" || path == "/metrics");
    if !public {
        authenticate(st, &req, peer)?;
    }
    let q = Query::parse(req.uri().query())?;
    let segs = path_segments(&path)?;
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let m = req.method().clone();
    use Method as M;
    match segs.as_slice() {
        ["healthz"] => {
            allow(&m, &[M::GET])?;
            Ok(healthz(st, &q))
        }
        ["metrics"] => {
            allow(&m, &[M::GET])?;
            q.only(&[])?;
            metrics_text(st).await
        }
        ["v1", "status"] => {
            allow(&m, &[M::GET])?;
            q.only(&[])?;
            let b = Arc::clone(&st.backend);
            Ok(json_response(200, &blocking(move || b.status()).await?))
        }
        ["v1", "engines"] => {
            allow(&m, &[M::GET])?;
            q.only(&["cursor", "limit"])?;
            let b = Arc::clone(&st.backend);
            let engines = blocking(move || b.engines()).await?;
            let mut items: Vec<(String, Value)> = engines
                .into_iter()
                .map(|e| {
                    (
                        e.kind.clone(),
                        serde_json::to_value(e).unwrap_or(Value::Null),
                    )
                })
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(json_response(200, &page(items, &q, "engines", false)?))
        }
        ["v1", "engines", kind, "schema"] => {
            allow(&m, &[M::GET])?;
            q.only(&[])?;
            engine_schema(st, kind).await
        }
        ["v1", "apply"] => {
            allow(&m, &[M::POST])?;
            q.only(&["dry_run"])?;
            apply(st, &q, req).await
        }
        ["v1", "reload"] => {
            allow(&m, &[M::POST])?;
            q.only(&["dry_run"])?;
            let dry = q.dry_run()?;
            let b = Arc::clone(&st.backend);
            let r = blocking(move || b.reload(dry))
                .await?
                .map_err(write_error)?;
            Ok(json_response(200, &write_result(&r)))
        }
        ["v1", "revisions"] => {
            allow(&m, &[M::GET])?;
            q.only(&["cursor", "limit"])?;
            let b = Arc::clone(&st.backend);
            let revs = blocking(move || b.revisions()).await?;
            let items = revs
                .into_iter()
                .map(|mut r| {
                    let n = r.get("revision").and_then(Value::as_u64).unwrap_or(0);
                    if let Value::Object(m) = &mut r {
                        m.remove("resources");
                    }
                    (format!("{n:020}"), r)
                })
                .collect();
            Ok(json_response(200, &page(items, &q, "revisions", true)?))
        }
        ["v1", "revisions", n] => {
            allow(&m, &[M::GET])?;
            q.only(&[])?;
            let n = revision_param(n)?;
            let b = Arc::clone(&st.backend);
            match blocking(move || b.revision(n)).await? {
                Some(r) => Ok(json_response(200, &r)),
                None => Err(Problem::not_found(format!(
                    "revision {n} is not kept (the daemon keeps the last 50); list them with GET /v1/revisions"
                ))),
            }
        }
        ["v1", "revisions", n, "rollback"] => {
            allow(&m, &[M::POST])?;
            q.only(&["dry_run"])?;
            let n = revision_param(n)?;
            let dry = q.dry_run()?;
            let b = Arc::clone(&st.backend);
            let r = blocking(move || b.rollback(n, dry))
                .await?
                .map_err(write_error)?;
            Ok(json_response(200, &write_result(&r)))
        }
        ["v1", "artifacts"] => {
            if m == M::GET {
                q.only(&["cursor", "limit"])?;
                list_artifacts(st, &q).await
            } else if m == M::POST {
                q.only(&[])?;
                upload_artifact(st, req).await
            } else {
                Err(method_not_allowed(&[M::GET, M::POST]))
            }
        }
        ["v1", "artifacts", r] => {
            let r = artifact_param(r)?;
            if m == M::GET {
                q.only(&[])?;
                get_artifact(st, r).await
            } else if m == M::DELETE {
                q.only(&[])?;
                delete_artifact(st, r).await
            } else {
                Err(method_not_allowed(&[M::GET, M::DELETE]))
            }
        }
        ["v1", "policies", name, "engines", config] => {
            allow(&m, &[M::PATCH])?;
            q.only(&["dry_run"])?;
            let name = name_param(name, "name")?;
            let config = name_param(config, "config")?;
            patch_mode(st, &q, name, config, req).await
        }
        ["v1", "events", rest @ ..] => crate::events::route(st, rest, &m, &q, req).await,
        ["v1", seg] if kind_of(seg).is_some() => {
            allow(&m, &[M::GET])?;
            q.only(&["cursor", "limit"])?;
            let kind = kind_of(seg).unwrap_or(Kind::Site);
            let b = Arc::clone(&st.backend);
            let mut items: Vec<(String, Value)> = blocking(move || b.list(kind))
                .await?
                .into_iter()
                .map(|s| {
                    let name = s
                        .value
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    (name, s.value)
                })
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(json_response(200, &page(items, &q, kind.segment(), false)?))
        }
        ["v1", seg, name] if kind_of(seg).is_some() => {
            let kind = kind_of(seg).unwrap_or(Kind::Site);
            if m == M::GET {
                q.only(&[])?;
                let name = name_param(name, "name")?;
                get_resource(st, kind, name).await
            } else if m == M::PUT {
                q.only(&["dry_run"])?;
                let name = name_param(name, "name")?;
                put_resource(st, &q, kind, name, req).await
            } else if m == M::DELETE {
                q.only(&["dry_run"])?;
                let name = name_param(name, "name")?;
                delete_resource(st, &q, kind, name, &req).await
            } else {
                Err(method_not_allowed(&[M::GET, M::PUT, M::DELETE]))
            }
        }
        _ => Err(Problem::not_found(format!(
            "nothing exists at {}",
            path.chars().take(200).collect::<String>()
        ))),
    }
}

/// Fails with `405` unless the method is one of `allowed`.
pub(crate) fn allow(m: &Method, allowed: &[Method]) -> Result<()> {
    if allowed.contains(m) {
        Ok(())
    } else {
        Err(method_not_allowed(allowed))
    }
}

fn kind_of(seg: &str) -> Option<Kind> {
    Kind::ALL.into_iter().find(|k| k.segment() == seg)
}

// --- Health and metrics -----------------------------------------------------

fn healthz(st: &State, q: &Query) -> Resp {
    if let Err(p) = q.only(&[]) {
        return problem(&p);
    }
    match st.backend.ready() {
        Ok(()) => response(200, "text/plain; charset=utf-8", b"ok".to_vec()),
        Err(detail) => problem(&Problem::new(ProblemType::Unavailable, detail)),
    }
}

/// Off the runtime: the backend takes the configuration lock (held during
/// a reload or write) and asks each engine for its health, and on Linux
/// the process metrics read /proc. None of that may park a worker thread
/// that also serves connector streams.
async fn metrics_text(st: &State) -> Result<Resp> {
    let backend = Arc::clone(&st.backend);
    let registry = Arc::clone(&st.registry);
    let text = blocking(move || {
        let mut enc = Encoder::new();
        backend.metrics(&mut enc);
        registry.encode(&mut enc);
        process::encode(&mut enc);
        enc.finish()
    })
    .await?;
    Ok(response(200, metrics::CONTENT_TYPE, text.into_bytes()))
}

// --- Engines ----------------------------------------------------------------

async fn engine_schema(st: &State, kind: &str) -> Result<Resp> {
    if !is_valid_engine_kind(kind) {
        return Err(Problem::bad_request(format!(
            "invalid path parameter kind: {:?} is not an engine kind",
            kind.chars().take(80).collect::<String>()
        )));
    }
    let b = Arc::clone(&st.backend);
    let k = kind.to_owned();
    let (schema, kinds) = blocking(move || (b.engine_schema(&k), b.engines())).await?;
    match schema {
        Some(s) => Ok(json_response(200, &s)),
        None => {
            let kinds: Vec<String> = kinds.into_iter().map(|e| e.kind).collect();
            Err(Problem::not_found(format!(
                "engine kind {kind:?} is not registered in this build; registered: {}",
                if kinds.is_empty() {
                    "none".to_owned()
                } else {
                    kinds.join(", ")
                }
            )))
        }
    }
}

// --- Resources --------------------------------------------------------------

async fn current(st: &State, kind: Kind, name: &str) -> Result<Option<Stored>> {
    let b = Arc::clone(&st.backend);
    let n = name.to_owned();
    blocking(move || b.get(kind, &n)).await
}

async fn get_resource(st: &State, kind: Kind, name: String) -> Result<Resp> {
    match current(st, kind, &name).await? {
        Some(s) => Ok(with_etag(json_response(200, &s.value), &etag(&s.value))),
        None => Err(Problem::not_found(format!(
            "{kind} {name:?} does not exist"
        ))),
    }
}

async fn put_resource(
    st: &State,
    q: &Query,
    kind: Kind,
    name: String,
    req: Request<Incoming>,
) -> Result<Resp> {
    let dry = q.dry_run()?;
    let cond = if_match(&req)?;
    let create_only = if_none_match(&req)?;
    let body = read_json(req).await?;
    let Value::Object(obj) = &body else {
        return Err(invalid("", "a resource must be a JSON object"));
    };
    match obj.get("kind") {
        None => {
            return Err(invalid(
                "/kind",
                format!("missing key kind (expected {kind})"),
            ));
        }
        Some(Value::String(k)) if k == kind.as_str() => {}
        Some(other) => {
            return Err(invalid(
                "/kind",
                format!("kind {other} does not match the path: expected {kind}"),
            ));
        }
    }
    if let Some(Value::String(n)) = obj.get("name")
        && *n != name
    {
        return Err(invalid(
            "/name",
            format!("name {n:?} does not match the name in the path, {name:?}"),
        ));
    }
    let what = format!("{kind} {name:?}");
    let pre: Precondition =
        Box::new(move |cur| check_preconditions(&cond, create_only, cur, &what));
    let b = Arc::clone(&st.backend);
    let (result, stored) = blocking(move || b.put(body, dry, pre))
        .await?
        .map_err(write_error)?;
    // A resource that did not exist is always reported as created.
    let created = result
        .changes
        .iter()
        .any(|c| c.kind == kind && c.name == name && c.operation == Operation::Created);
    let status = if created { 201 } else { 200 };
    Ok(with_etag(
        json_response(status, &write_result(&result)),
        &etag(&stored),
    ))
}

async fn delete_resource(
    st: &State,
    q: &Query,
    kind: Kind,
    name: String,
    req: &Request<Incoming>,
) -> Result<Resp> {
    let dry = q.dry_run()?;
    let cond = if_match(req)?;
    let what = format!("{kind} {name:?}");
    let pre: Precondition = Box::new(move |cur| check_preconditions(&cond, false, cur, &what));
    let b = Arc::clone(&st.backend);
    let r = blocking(move || b.delete(kind, &name, dry, pre))
        .await?
        .map_err(write_error)?;
    Ok(json_response(200, &write_result(&r)))
}

async fn patch_mode(
    st: &State,
    q: &Query,
    name: String,
    config: String,
    req: Request<Incoming>,
) -> Result<Resp> {
    let dry = q.dry_run()?;
    let cond = if_match(&req)?;
    let body = read_json(req).await?;
    let Value::Object(obj) = body else {
        return Err(invalid(
            "",
            "the body must be a JSON object: {\"mode\": ...}",
        ));
    };
    if let Some(k) = obj.keys().find(|k| *k != "mode") {
        return Err(invalid(
            &format!("/{k}"),
            format!("unknown key {k} (expected mode)"),
        ));
    }
    let mode = match obj.get("mode") {
        None => return Err(invalid("/mode", "missing key mode")),
        Some(Value::String(s)) if ["off", "detect", "block"].contains(&s.as_str()) => s.clone(),
        Some(v) => {
            return Err(invalid(
                "/mode",
                format!("invalid value {v}: expected off, detect or block"),
            ));
        }
    };
    let what = format!("Policy {name:?}");
    // Read, change one entry, write back if the Policy is still what was
    // read (checked under the backend's write lock). A concurrent change
    // in between makes the write fail; the next round reads it again, and
    // answers 412 if the client's If-Match no longer matches.
    for _ in 0..ATTEMPTS {
        let Some(cur) = current(st, Kind::Policy, &name).await? else {
            return Err(Problem::not_found(format!("{what} does not exist")));
        };
        check_preconditions(&cond, false, Some(&cur.value), &what)
            .map_err(|d| Problem::new(ProblemType::PreconditionFailed, d))?;
        let policy = with_mode(cur.value.clone(), &config, &mode, &what)?;
        let seen = etag(&cur.value);
        let pre: Precondition = Box::new(move |now| match now {
            Some(v) if etag(v) == seen => Ok(()),
            _ => Err(String::new()),
        });
        let b = Arc::clone(&st.backend);
        match blocking(move || b.put(policy, dry, pre)).await? {
            Err(WriteError::PreconditionFailed(_)) => continue,
            r => {
                let (result, stored) = r.map_err(write_error)?;
                return Ok(with_etag(
                    json_response(200, &write_result(&result)),
                    &etag(&stored),
                ));
            }
        }
    }
    Err(Problem::new(
        ProblemType::PreconditionFailed,
        format!("{what} kept changing while this request tried to update it; retry"),
    ))
}

/// Rounds of read and conditional write in `PATCH` before giving up.
const ATTEMPTS: usize = 3;

/// `policy` with the mode of its entry for `config` set to `mode`.
fn with_mode(mut policy: Value, config: &str, mode: &str, what: &str) -> Result<Value> {
    let entries = policy
        .get_mut("engines")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| Problem::internal(format!("{what} has no engines list")))?;
    let configs: Vec<String> = entries
        .iter()
        .filter_map(|e| e.get("config").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let Some(entry) = entries
        .iter_mut()
        .find(|e| e.get("config").and_then(Value::as_str) == Some(config))
    else {
        return Err(Problem::not_found(format!(
            "{what} has no entry for config {config:?}; entries: {}",
            if configs.is_empty() {
                "none".to_owned()
            } else {
                configs.join(", ")
            }
        )));
    };
    if let Value::Object(e) = entry {
        e.insert("mode".into(), Value::String(mode.to_owned()));
    }
    Ok(policy)
}

async fn apply(st: &State, q: &Query, req: Request<Incoming>) -> Result<Resp> {
    let dry = q.dry_run()?;
    let body = read_json(req).await?;
    let Value::Object(mut obj) = body else {
        return Err(invalid(
            "",
            "the body must be a JSON object: {\"resources\": [...]}",
        ));
    };
    if let Some(k) = obj.keys().find(|k| *k != "resources") {
        return Err(invalid(
            &format!("/{k}"),
            format!("unknown key {k} (expected resources)"),
        ));
    }
    let resources = match obj.remove("resources") {
        None => return Err(invalid("/resources", "missing key resources")),
        Some(Value::Array(a)) if a.is_empty() => {
            return Err(invalid("/resources", "at least one resource is required"));
        }
        Some(Value::Array(a)) => a,
        Some(_) => return Err(invalid("/resources", "resources must be an array")),
    };
    let b = Arc::clone(&st.backend);
    let r = blocking(move || b.apply(resources, dry))
        .await?
        .map_err(write_error)?;
    Ok(json_response(200, &write_result(&r)))
}

// --- Artifacts --------------------------------------------------------------

fn artifact_param(s: &str) -> Result<ArtifactRef> {
    s.parse()
        .map_err(|e| Problem::bad_request(format!("invalid path parameter ref: {e}")))
}

fn artifact_json(m: &Meta, revisions: Vec<u64>) -> Value {
    json!({
        "ref": m.reference,
        "digest": m.digest,
        "builtin": m.builtin,
        "size_bytes": m.size,
        "created_at": format_time(m.created_at),
        "revisions": revisions,
    })
}

async fn list_artifacts(st: &State, q: &Query) -> Result<Resp> {
    let a = Arc::clone(&st.artifacts);
    let b = Arc::clone(&st.backend);
    let items = blocking(move || {
        a.list().map(|list| {
            list.into_iter()
                .map(|m| {
                    let revs = b.artifact_revisions(&m.reference);
                    (m.reference.clone(), artifact_json(&m, revs))
                })
                .collect::<Vec<_>>()
        })
    })
    .await?
    .map_err(|e| Problem::internal(format!("cannot list artifacts: {e}")))?;
    Ok(json_response(200, &page(items, q, "artifacts", false)?))
}

async fn get_artifact(st: &State, r: ArtifactRef) -> Result<Resp> {
    let a = Arc::clone(&st.artifacts);
    let b = Arc::clone(&st.backend);
    let shown = r.to_string();
    let found = blocking(move || {
        a.get(&r).map(|m| {
            m.map(|m| {
                let revs = b.artifact_revisions(&m.reference);
                artifact_json(&m, revs)
            })
        })
    })
    .await?
    .map_err(|e| Problem::internal(format!("cannot read artifact {shown}: {e}")))?;
    match found {
        Ok(v) => Ok(json_response(200, &v)),
        Err(detail) => Err(Problem::not_found(detail)),
    }
}

async fn delete_artifact(st: &State, r: ArtifactRef) -> Result<Resp> {
    let shown = r.to_string();
    let _w = st.writes.lock().await;
    let a = Arc::clone(&st.artifacts);
    let b = Arc::clone(&st.backend);
    let s = shown.clone();
    let outcome = blocking(move || -> std::io::Result<Result<()>> {
        let m = match a.get(&r)? {
            Ok(m) => m,
            Err(detail) => return Ok(Err(Problem::not_found(detail))),
        };
        if m.builtin {
            return Ok(Err(Problem::new(
                ProblemType::ReadOnly,
                format!("cannot delete {s}: it is installed by the shrike package"),
            )));
        }
        let revs = b.artifact_revisions(&s);
        if !revs.is_empty() {
            let list: Vec<String> = revs.iter().map(u64::to_string).collect();
            return Ok(Err(Problem::new(
                ProblemType::InUse,
                format!(
                    "cannot delete artifact {s}: referenced by revisions {}",
                    list.join(", ")
                ),
            )
            .with("revisions", revs)));
        }
        let hex = s.strip_prefix("sha256:").unwrap_or(&s).to_owned();
        if a.delete(&hex)? {
            Ok(Ok(()))
        } else {
            Ok(Err(Problem::not_found(format!(
                "artifact {s} does not exist"
            ))))
        }
    })
    .await?
    .map_err(|e| Problem::internal(format!("cannot delete artifact {shown}: {e}")))?;
    outcome?;
    Ok(no_content())
}

async fn upload_artifact(st: &State, req: Request<Incoming>) -> Result<Resp> {
    content_type_is(&req, "application/octet-stream")?;
    if content_length(&req).is_some_and(|n| n > MAX_UPLOAD_BYTES) {
        return Err(too_large(MAX_UPLOAD_BYTES));
    }
    let a = Arc::clone(&st.artifacts);
    let (tmp, file) = blocking(move || a.temp_file()).await?.map_err(|e| {
        Problem::internal(format!(
            "cannot create a temporary file for the upload: {e}"
        ))
    })?;
    let result = stream_upload(req.into_body(), tokio::fs::File::from_std(file)).await;
    let digest = match result {
        Ok(d) => d,
        Err(p) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(p);
        }
    };
    let _w = st.writes.lock().await;
    let a = Arc::clone(&st.artifacts);
    let t = tmp.clone();
    let committed = blocking(move || a.commit(&t, &digest)).await?;
    let (meta, created) = match committed {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(Problem::internal(format!("cannot store the artifact: {e}")));
        }
    };
    let b = Arc::clone(&st.backend);
    let reference = meta.reference.clone();
    let revs = blocking(move || b.artifact_revisions(&reference)).await?;
    tracing::info!(
        artifact = meta.reference.as_str(),
        size = meta.size,
        created,
        "artifact uploaded"
    );
    Ok(json_response(
        if created { 201 } else { 200 },
        &artifact_json(&meta, revs),
    ))
}

/// Writes the body to `file` while hashing it; at most 256 MiB.
async fn stream_upload(mut body: Incoming, mut file: tokio::fs::File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let io = |e: std::io::Error| Problem::internal(format!("cannot write the upload: {e}"));
    loop {
        let frame = tokio::time::timeout(BODY_IDLE, body.frame())
            .await
            .map_err(|_| Problem::bad_request("the upload stalled for 30 seconds"))?;
        let Some(frame) = frame else { break };
        let frame = frame
            .map_err(|e| Problem::bad_request(format!("cannot read the request body: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        total += data.len() as u64;
        if total > MAX_UPLOAD_BYTES {
            return Err(too_large(MAX_UPLOAD_BYTES));
        }
        hasher.update(&data);
        file.write_all(&data).await.map_err(io)?;
    }
    file.flush().await.map_err(io)?;
    file.sync_all().await.map_err(io)?;
    Ok(hex(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let t = UNIX_EPOCH + Duration::from_millis(1_764_752_130_123);
        assert_eq!(format_time(t), "2025-12-03T08:55:30.123Z");
        assert_eq!(format_time(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(format_time(leap), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn etags_ignore_origin_only() {
        let a = json!({"kind": "Site", "name": "a", "origin": "api"});
        let b = json!({"kind": "Site", "name": "a", "origin": "file"});
        let c = json!({"kind": "Site", "name": "b", "origin": "api"});
        assert_eq!(etag(&a), etag(&b));
        assert_ne!(etag(&a), etag(&c));
        assert!(etag(&a).starts_with('"') && etag(&a).ends_with('"'));
    }

    #[test]
    fn queries() {
        let q = Query::parse(Some("limit=5&cursor=a%2Eb&dry_run=true")).unwrap();
        assert_eq!(q.limit().unwrap(), 5);
        assert_eq!(q.get("cursor"), Some("a.b"));
        assert!(q.dry_run().unwrap());
        assert!(q.only(&["limit", "cursor"]).is_err());
        assert!(Query::parse(Some("a=1&a=2")).is_err());
        assert!(Query::parse(Some("a=%zz")).is_err());
        // Two hex digits after `%`: `%+1` is not byte 1, `%-1` not 0xFF.
        for q in ["a=%+1", "a=%-1", "a=% 1", "a=%4", "a=%", "%+1=a"] {
            let e = Query::parse(Some(q)).err().map(|e| e.detail);
            assert_eq!(
                e.as_deref(),
                Some("the query string is not valid percent-encoded UTF-8"),
                "{q}"
            );
        }
        let q = Query::parse(Some("a=x+y%2By")).unwrap();
        assert_eq!(q.0, [("a".to_owned(), b"x y+y".to_vec())]);
        // Bytes that are not UTF-8: only for the byte parameters.
        let q = Query::parse(Some("path=%2F%FF&limit=1")).unwrap();
        assert!(q.only(&["path", "limit"]).is_ok());
        assert_eq!(q.get_bytes("path"), Some(&b"/\xff"[..]));
        let q = Query::parse(Some("cursor=%FF")).unwrap();
        assert!(q.only(&["cursor"]).is_err());
        let q = Query::parse(Some("limit=5000")).unwrap();
        assert_eq!(
            q.limit().unwrap_err().detail,
            "invalid query parameter limit: 5000 is above the maximum 1000"
        );
        assert!(Query::parse(Some("limit=0")).unwrap().limit().is_err());
        assert!(Query::parse(Some("dry_run=1")).unwrap().dry_run().is_err());
    }

    #[test]
    fn path_segments_are_decoded_after_splitting() {
        let segs = |p: &str| path_segments(p).map_err(|e| e.detail);
        let digest = "0".repeat(64);
        assert_eq!(
            segs(&format!("/v1/artifacts/sha256%3A{digest}")).unwrap(),
            ["v1", "artifacts", &format!("sha256:{digest}")]
        );
        assert_eq!(
            segs("/v1/artifacts/builtin%3aml-model").unwrap(),
            ["v1", "artifacts", "builtin:ml-model"]
        );
        // An encoded name decodes to the name; one that is no name stays a
        // 400 from the parameter check, not a new segment.
        assert_eq!(
            segs("/v1/sites/shop%2Dfront").unwrap(),
            ["v1", "sites", "shop-front"]
        );
        assert_eq!(segs("/v1/sites/a%3Ab").unwrap(), ["v1", "sites", "a:b"]);
        assert!(name_param("a:b", "name").is_err());
        // `+` is not a space in a path.
        assert_eq!(segs("/v1/sites/a+b").unwrap(), ["v1", "sites", "a+b"]);
        assert_eq!(segs("/").unwrap(), [""]);
        for (p, why) in [
            ("/v1/sites/a%2Fb", "decodes to a /"),
            ("/v1/sites/a%2fb", "decodes to a /"),
            ("/v1/%2F/status", "decodes to a /"),
            ("/v1/sites/a%zz", "invalid percent escape"),
            ("/v1/sites/a%4", "invalid percent escape"),
            ("/v1/sites/a%", "invalid percent escape"),
            ("/v1/sites/a%+1", "invalid percent escape"),
            ("/v1/sites/a%00", "NUL byte"),
            ("/v1/sites/a%FF", "does not decode to UTF-8"),
        ] {
            let e = segs(p).unwrap_err();
            assert!(e.contains(why), "{p}: {e}");
        }
        // Decoded once: `%253A` is the text `%3A`.
        assert_eq!(segs("/v1/sites/%253A").unwrap(), ["v1", "sites", "%3A"]);
    }

    #[test]
    fn pages_and_cursors() {
        let items = |n: usize| -> Vec<(String, Value)> {
            (0..n).map(|i| (format!("n{i}"), json!(i))).collect()
        };
        let q = Query::parse(Some("limit=2")).unwrap();
        let p = page(items(3), &q, "sites", false).unwrap();
        assert_eq!(p["items"], json!([0, 1]));
        let c = p["next_cursor"].as_str().unwrap().to_owned();
        let q = Query::parse(Some(&format!("limit=2&cursor={c}"))).unwrap();
        let p = page(items(3), &q, "sites", false).unwrap();
        assert_eq!(p["items"], json!([2]));
        assert_eq!(p["next_cursor"], Value::Null);
        // A cursor of another list.
        assert!(page(items(3), &q, "policies", false).is_err());
        let q = Query::parse(Some("cursor=sites.zz")).unwrap();
        assert!(page(items(3), &q, "sites", false).is_err());
        // Exactly one page: no cursor.
        let q = Query::parse(Some("limit=3")).unwrap();
        assert_eq!(
            page(items(3), &q, "sites", false).unwrap()["next_cursor"],
            Value::Null
        );
    }

    #[test]
    fn names_and_revisions() {
        assert!(is_name("default"));
        assert!(!is_name("Default"));
        assert!(!is_name("-a"));
        assert!(!is_name(&"a".repeat(64)));
        assert_eq!(revision_param("7").unwrap(), 7);
        assert!(revision_param("0").is_err());
        assert!(revision_param("+7").is_err());
        assert!(revision_param("x").is_err());
    }
}
