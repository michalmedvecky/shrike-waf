//! Redaction (contract C7 "Redaction"): builds the stored [`Event`] of a
//! finished transaction, with every value whose name is sensitive replaced
//! by the placeholder, data that cannot be checked by name withheld, and
//! evidence windows for findings whose field is not readable in the record.
//!
//! Redaction never parses the request: it replaces the raw spans the
//! normaliser reported for each field (C5 "Raw spans"). The one exception,
//! headers whose value is a URL ([`is_url_value`]), are split by the
//! normaliser itself (their value is normalised as a target), not by a
//! second parser.
//!
//! Cost: redaction works on the body prefix (`capture_body_bytes`) plus a
//! constant per field and per finding. Names longer than [`MAX_NAME`] are
//! not matched but treated as unchecked, and fields beyond the prefix are
//! looked at only up to [`MAX_FIELD_SCAN`] bytes.

use std::ops::Range;

use bytes::Bytes;
use shrike_core::normaliser::{self, decode};
use shrike_core::pipeline::Report;
use shrike_core::{
    BodyState, Field, FieldRef, FieldSpan, Finding, HttpVersion, LocationKind, NormalisedView,
    Request, SpanSource, Transaction,
};

use crate::record::{
    EngineDecision, Event, EventBody, EventDecision, EventFinding, EventHeader, Evidence, Label,
    id_time_ms,
};

/// The default sensitive-name strings (C7 "Sensitive names").
pub const DEFAULT_NAMES: [&str; 14] = [
    "authorization",
    "cookie",
    "apikey",
    "pass",
    "pwd",
    "secret",
    "token",
    "card",
    "cvv",
    "ssn",
    "signature",
    "session",
    "jwt",
    "credential",
];

/// The longest name that is matched against the sensitive strings: C1's
/// field name limit. A longer name is unchecked (C7): a query value under it
/// is replaced, a structured body holding it is withheld. This keeps the
/// matching cost constant per field.
pub const MAX_NAME: usize = 1024;

/// The most raw bytes of one field beyond the body prefix that are scanned
/// when a finding needs its evidence or name; a larger field is treated as
/// unreadable (no evidence, its name replaced).
pub const MAX_FIELD_SCAN: usize = 64 << 10;

/// Whether a header value is a URL that can repeat a request's query (C7
/// "URL headers"): after leading spaces and tabs it starts with `/` and
/// holds a `?`, or starts with `scheme://`. `Referer`, `X-Original-URI`,
/// `X-Forwarded-Uri`, `X-Original-URL`, `X-Envoy-Original-Path` and headers
/// nobody listed are all caught by the value, not the name.
pub fn is_url_value(value: &[u8]) -> bool {
    let start = value
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(value.len());
    let v = &value[start..];
    if v.first() == Some(&b'/') {
        return v.contains(&b'?');
    }
    let Some(sep) = v
        .iter()
        .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    else {
        return false;
    };
    sep > 0 && v[0].is_ascii_alphabetic() && v[sep..].starts_with(b"://")
}

/// Bytes an `application/x-www-form-urlencoded` serializer always
/// percent-encodes (`"`, `{`, `}`, `<`, space, CR, LF): a form body holding
/// one raw was not written as a form (often JSON sent with the form type),
/// so it is withheld (C7).
/// Whether `bytes` hold a byte a form serializer never sends raw. Plain
/// byte comparisons over fixed chunks, so the compiler vectorizes it.
fn has_not_form_byte(bytes: &[u8]) -> bool {
    fn hit(c: &[u8]) -> bool {
        c.iter().fold(0u8, |a, &b| {
            a | u8::from(b == b'"')
                | u8::from(b == b'{')
                | u8::from(b == b'}')
                | u8::from(b == b'<')
                | u8::from(b == b' ')
                | u8::from(b == b'\r')
                | u8::from(b == b'\n')
        }) != 0
    }
    let (chunks, rest) = bytes.as_chunks::<256>();
    chunks.iter().any(|c| hit(c)) || hit(rest)
}

/// The evidence window (spec 6.7, C4 fixed limits).
pub const EVIDENCE_BYTES: usize = 256;

/// The redaction settings: the sensitive names and the body prefix size.
#[derive(Debug, Clone)]
pub struct Redactor {
    /// The sensitive strings, compared form: lowercase, without `-` and `_`.
    names: Vec<Vec<u8>>,
    capture_body_bytes: usize,
    /// `events.redaction: none` (C7 product owner decision 5): nothing is
    /// replaced or withheld; the evidence rules stay.
    off: bool,
}

/// Lowercase ASCII without `-` and `_`: the form names are compared in.
fn fold(name: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend(
        name.iter()
            .filter(|&&b| b != b'-' && b != b'_')
            .map(u8::to_ascii_lowercase),
    );
}

/// The flag of an event stored while `events.redaction: none` was set
/// (C7): nothing in it was redacted or withheld.
pub const UNREDACTED: &str = "unredacted";

/// The placeholder for `n` replaced bytes.
pub fn placeholder(n: usize) -> String {
    format!("__redacted_{n}__")
}

impl Redactor {
    /// The default list plus the operator's `events.redact_names` (C4), and
    /// the body prefix size `events.capture_body_bytes`.
    pub fn new(extra: &[String], capture_body_bytes: usize) -> Self {
        let mut names = Vec::new();
        for s in DEFAULT_NAMES
            .iter()
            .copied()
            .chain(extra.iter().map(String::as_str))
        {
            let mut f = Vec::new();
            fold(s.as_bytes(), &mut f);
            if !f.is_empty() && !names.contains(&f) {
                names.push(f);
            }
        }
        Redactor {
            names,
            capture_body_bytes,
            off: false,
        }
    }

    /// `events.redaction: none`, for lab and honeypot instances only (C7
    /// product owner decision 5): no name is sensitive, no userinfo or URL
    /// value is replaced, no body is withheld, and every body byte up to
    /// `capture_body_bytes` is stored. The evidence rules are unchanged.
    pub fn off(capture_body_bytes: usize) -> Self {
        Redactor {
            names: Vec::new(),
            capture_body_bytes,
            off: true,
        }
    }

    /// Whether this is [`Redactor::off`].
    pub fn is_off(&self) -> bool {
        self.off
    }

    /// The body prefix size.
    pub fn capture_body_bytes(&self) -> usize {
        self.capture_body_bytes
    }

    /// Whether a (decoded) name is sensitive: after removing `-` and `_` and
    /// folding ASCII case, it contains one of the strings. A name longer
    /// than [`MAX_NAME`] is unchecked and counts as sensitive. No
    /// allocation; at most [`MAX_NAME`] times the strings' total length.
    pub fn is_sensitive(&self, name: &[u8]) -> bool {
        if self.off {
            return false;
        }
        if name.len() > MAX_NAME {
            return true;
        }
        let skip = |b: u8| b == b'-' || b == b'_';
        (0..name.len()).filter(|&i| !skip(name[i])).any(|i| {
            let first = name[i].to_ascii_lowercase();
            self.names.iter().any(|n| {
                if n[0] != first {
                    return false;
                }
                // Compare the folded name from `i` with `n`.
                let mut k = 0;
                for &b in &name[i..] {
                    if skip(b) {
                        continue;
                    }
                    if b.to_ascii_lowercase() != n[k] {
                        return false;
                    }
                    k += 1;
                    if k == n.len() {
                        return true;
                    }
                }
                false
            })
        })
    }

    /// Whether a raw header name is sensitive; header names are decoded like
    /// values (C5) before they are compared.
    fn header_sensitive(&self, raw: &[u8]) -> bool {
        if self.off {
            return false;
        }
        if raw.len() > MAX_NAME {
            return true;
        }
        if raw.contains(&b'%') {
            self.is_sensitive(&decode(LocationKind::Header, raw))
        } else {
            self.is_sensitive(raw)
        }
    }

    /// Builds the redacted event of a finished transaction. `sampled` is set
    /// for an event written by clean sampling.
    pub fn event(&self, tx: &Transaction, report: &Report, sampled: bool) -> Redacted {
        let request = tx.request();
        let view = tx.parsed();
        let has_spans = view.fields().is_empty() || view.span(0).is_some();
        // Views built by the normaliser always have spans; only hand-built
        // views (tests in shrike-core) lack them. Kept as a safe fallback.
        debug_assert!(has_spans, "a normalised view without spans");

        let mut work = Work::default();
        if self.off {
            // `events.redaction: none`: nothing to collect.
        } else if has_spans {
            self.collect(view, &mut work);
        } else if let Some(q) = request.target.iter().position(|&b| b == b'?') {
            // A view without spans cannot be checked: the whole query goes.
            work.target.push(Repl::plain(q + 1..request.target.len()));
            work.body_unchecked = true;
        }
        let mut has_userinfo = !self.off && userinfo(&request.target, &mut work.target);
        let (target, target_done) = apply(&request.target, &mut work.target, usize::MAX);

        // Headers.
        let mut headers = Vec::with_capacity(request.headers.len());
        let mut header_state = vec![HeaderState::Kept; request.headers.len()];
        for (i, h) in request.headers.iter().enumerate() {
            if self.header_sensitive(&h.name) {
                header_state[i] = HeaderState::Redacted;
                headers.push(EventHeader {
                    name: h.name.to_vec(),
                    value: None,
                    redacted_bytes: Some(h.value.len()),
                });
            } else if !self.off && is_url_value(&h.value) {
                let value = self.url_value(&h.value);
                if value != h.value[..] {
                    header_state[i] = HeaderState::Altered;
                }
                headers.push(EventHeader {
                    name: h.name.to_vec(),
                    value: Some(value),
                    redacted_bytes: None,
                });
            } else {
                headers.push(EventHeader {
                    name: h.name.to_vec(),
                    value: Some(h.value.to_vec()),
                    redacted_bytes: None,
                });
            }
        }

        // Body.
        let body = tx.body();
        let state = tx.body_state();
        let has_body = state != BodyState::None && !body.is_empty();
        let mut withheld = has_body
            && !self.off
            && normaliser::body_has_names(request)
            && (work.body_unchecked || !normaliser::body_coding_known(request));
        let form = has_body && !self.off && normaliser::body_is_form(request);
        let (mut prefix, mut body_done, mut consumed) = if !has_body || withheld {
            (Vec::new(), Vec::new(), 0)
        } else {
            let (mut out, done) = apply(body, &mut work.body, self.capture_body_bytes);
            let consumed = consumed_up_to(&done, body.len(), self.capture_body_bytes);
            out.truncate(self.capture_body_bytes);
            (out, done, consumed)
        };
        // A form body with a byte no form serializer sends raw was not split
        // as its sender meant (often JSON sent with the form type): withheld.
        // The part the prefix shows is scanned here (cost bounded by the
        // capture size); a field beyond it is scanned when a finding needs
        // its evidence or name (`EvidenceCtx::form_tainted`).
        let scanned = consumed.max(self.capture_body_bytes).min(body.len());
        if form && !withheld && has_not_form_byte(&body[..scanned]) {
            withheld = true;
            prefix = Vec::new();
            body_done = Vec::new();
            consumed = 0;
        }
        let size_bytes = match state {
            BodyState::Complete => Some(body.len() as u64),
            BodyState::Truncated => request.content_length,
            BodyState::None if !request.has_body => Some(0),
            BodyState::None => request.content_length,
        };

        // The path is not redacted, but an absolute-form target's userinfo
        // is (C7), in the decoded path too; userinfo found only after
        // decoding also bars path evidence, so the two agree.
        let decoded_path = view
            .fields()
            .first()
            .filter(|f| f.kind == LocationKind::Path)
            .map(|f| {
                let mut r = Vec::new();
                if !self.off {
                    has_userinfo |= userinfo(&f.decoded, &mut r);
                }
                apply(&f.decoded, &mut r, usize::MAX).0
            })
            .unwrap_or_default();
        let ctx = EvidenceCtx {
            redactor: self,
            body,
            form: form && !withheld,
            scanned,
            has_userinfo,
            view,
            request,
            target_done: &target_done,
            body_done: &body_done,
            header_state: &header_state,
            withheld,
            consumed,
            has_spans,
        };
        let decisions = report
            .records
            .iter()
            .map(|r| EngineDecision {
                config: r.config.to_string(),
                engine: r.engine.to_string(),
                mode: r.mode,
                phase: r.phase.as_str().to_string(),
                duration_ms: r.duration.as_secs_f64() * 1000.0,
                decision: r.decision.as_ref().map(|d| EventDecision {
                    verdict: d.verdict,
                    score: d.score,
                    reason: d.reason.clone(),
                    message: d.message().to_string(),
                    findings: d
                        .findings
                        .iter()
                        .map(|f| EventFinding {
                            field: ctx.field_ref(f),
                            class: f.class().to_string(),
                            score: f.score(),
                            range: f.range(),
                            evidence: ctx.evidence(f),
                        })
                        .collect(),
                    tags: d.tags().iter().map(|t| t.to_string()).collect(),
                }),
                failure_reason: r.failure,
            })
            .collect();

        let mut flags = Vec::new();
        if view.partial_parse() {
            flags.push("partial_parse".to_string());
        }
        if report.would_block {
            flags.push("would_block".to_string());
        }
        if sampled {
            flags.push("sampled".to_string());
        }
        if withheld {
            flags.push("body_withheld".to_string());
        }
        if self.off {
            flags.push(UNREDACTED.to_string());
        }
        let outcome = &report.outcome;
        Redacted {
            event: Event {
                id: tx.id(),
                time_ms: id_time_ms(tx.id()),
                site: report.site.to_string(),
                client: tx.client().address,
                peer: tx.client().peer,
                method: request.method.to_vec(),
                target,
                headers,
                body: EventBody {
                    state,
                    size_bytes,
                    prefix,
                },
                decisions,
                action: outcome.action,
                status: outcome.status,
                enforced_by: outcome.config.as_ref().map(|c| c.to_string()),
                failure_reason: outcome.failure,
                duration_ms: report.duration.as_secs_f64() * 1000.0,
                revision: report.revision,
                flags,
                label: Label::None,
            },
            decoded_path,
        }
    }

    /// Collects the replacements the view's fields call for.
    fn collect(&self, view: &NormalisedView, work: &mut Work) {
        let fields = view.fields();
        // The decoded value of the last name field: the full name of the
        // value fields after it, whose `name` is cut to 1024 bytes (C5).
        let mut last_name: &[u8] = &[];
        for (i, f) in fields.iter().enumerate() {
            let Some(span) = view.span(i) else {
                continue;
            };
            if matches!(
                f.kind,
                LocationKind::QueryName | LocationKind::FormName | LocationKind::MultipartName
            ) {
                last_name = &f.decoded;
            }
            let name: &[u8] = if last_name.starts_with(&f.name) {
                last_name
            } else {
                &f.name
            };
            match (span.source, f.kind) {
                (SpanSource::Target, LocationKind::Query) if self.is_sensitive(name) => {
                    work.target.push(Repl::plain(span.raw));
                }
                // The query overflow: the rest of the target, from where it
                // starts, is one placeholder.
                (SpanSource::Target, LocationKind::BodyRaw) => {
                    work.target.push(Repl::plain(span.raw))
                }
                (SpanSource::Body, LocationKind::BodyRaw) => work.body_unchecked = true,
                // A body name too long to check: the body is withheld.
                (
                    SpanSource::Body,
                    LocationKind::FormName | LocationKind::MultipartName | LocationKind::JsonName,
                ) if f.decoded.len() > MAX_NAME => work.body_unchecked = true,
                (SpanSource::Body, LocationKind::Form | LocationKind::Multipart)
                    if self.is_sensitive(name) =>
                {
                    work.body.push(Repl::plain(span.raw));
                }
                (SpanSource::Body, LocationKind::JsonName) if self.is_sensitive(&f.decoded) => {
                    match span.value {
                        Some(v) => work.body.push(Repl {
                            range: v,
                            json: true,
                        }),
                        None => work.body_unchecked = true,
                    }
                }
                (SpanSource::Body, LocationKind::MultipartFilename) => {
                    // An unambiguous file part has no `multipart` field: its
                    // content is replaced whatever its name.
                    let inspected = fields
                        .get(i + 1)
                        .is_some_and(|n| n.kind == LocationKind::Multipart)
                        && view.span(i + 1).map(|s| s.raw) == span.value;
                    if let Some(v) = span.value
                        && !inspected
                    {
                        work.body.push(Repl::plain(v));
                    }
                }
                _ => {}
            }
        }
    }

    /// A URL header's value ([`is_url_value`]) with sensitive
    /// query values and userinfo replaced, split by the normaliser's own
    /// query code.
    fn url_value(&self, value: &Bytes) -> Vec<u8> {
        let req = Request::new(Bytes::new(), value.clone(), HttpVersion::Http11);
        let view = normaliser::normalise(&req, &Bytes::new(), BodyState::None);
        let mut work = Work::default();
        self.collect(&view, &mut work);
        userinfo(value, &mut work.target);
        apply(value, &mut work.target, usize::MAX).0
    }
}

/// The result of [`Redactor::event`].
#[derive(Debug, Clone)]
pub struct Redacted {
    /// The event.
    pub event: Event,
    /// The decoded `path` field, kept beside the event (C7 "The record").
    pub decoded_path: Vec<u8>,
}

/// One replacement.
#[derive(Debug, Clone)]
struct Repl {
    range: Range<usize>,
    /// A JSON value: written as a JSON string (C7 "What is replaced").
    json: bool,
}

impl Repl {
    fn plain(range: Range<usize>) -> Self {
        Repl { range, json: false }
    }
}

#[derive(Default)]
struct Work {
    target: Vec<Repl>,
    body: Vec<Repl>,
    /// Some body data did not become a named field: withhold the body if it
    /// is a form, JSON or multipart body.
    body_unchecked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderState {
    Kept,
    /// Value replaced by null.
    Redacted,
    /// Part of the value replaced (a URL header).
    Altered,
}

/// The userinfo of an absolute-form target: the bytes between `://` and
/// the last `@` of the authority (which ends at the first `/`, `?` or `#`).
/// Returns whether there was one.
fn userinfo(target: &[u8], out: &mut Vec<Repl>) -> bool {
    let Some(sep) = target.windows(3).position(|w| w == b"://") else {
        return false;
    };
    let scheme = &target[..sep];
    let valid_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    if !valid_scheme {
        return false;
    }
    let start = sep + 3;
    let end = target[start..]
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .map_or(target.len(), |i| start + i);
    match target[start..end].iter().rposition(|&c| c == b'@') {
        Some(at) => {
            out.push(Repl::plain(start..start + at));
            true
        }
        None => false,
    }
}

/// Applies the replacements to `src`, outermost first (a range inside an
/// earlier one is ignored), and stops once the output holds `limit` bytes.
/// An empty range (an absent or empty value) hides nothing and is skipped,
/// so a record read back has the same names (C7).
/// Returns the output (possibly longer than `limit`; the caller cuts it) and
/// the ranges actually replaced, in order.
fn apply(src: &[u8], repl: &mut [Repl], limit: usize) -> (Vec<u8>, Vec<Range<usize>>) {
    repl.sort_by(|a, b| {
        a.range
            .start
            .cmp(&b.range.start)
            .then(b.range.end.cmp(&a.range.end))
    });
    let mut out = Vec::with_capacity(src.len().min(limit));
    let mut done: Vec<Range<usize>> = Vec::new();
    let mut pos = 0;
    for r in repl.iter() {
        if out.len() >= limit {
            break;
        }
        if r.range.is_empty() || r.range.start < pos || r.range.end > src.len() {
            continue;
        }
        let take = (r.range.start - pos).min(limit - out.len());
        out.extend_from_slice(&src[pos..pos + take]);
        if pos + take < r.range.start {
            pos += take;
            break;
        }
        let n = r.range.len();
        let quoted = r.json && src.get(r.range.start) == Some(&b'"') && n >= 2;
        if quoted {
            out.push(b'"');
            out.extend_from_slice(placeholder(n - 2).as_bytes());
            out.push(b'"');
        } else if r.json {
            out.push(b'"');
            out.extend_from_slice(placeholder(n).as_bytes());
            out.push(b'"');
        } else {
            out.extend_from_slice(placeholder(n).as_bytes());
        }
        done.push(r.range.clone());
        pos = r.range.end;
    }
    if out.len() < limit {
        let take = (src.len() - pos).min(limit - out.len());
        out.extend_from_slice(&src[pos..pos + take]);
    }
    (out, done)
}

/// How many bytes of the source body, from its start, the stored prefix
/// shows unchanged or as a complete placeholder: the source offset where the
/// output reached `limit`. A replaced range counts as shown only when its
/// whole placeholder fits.
fn consumed_up_to(done: &[Range<usize>], src_len: usize, limit: usize) -> usize {
    let mut out = 0usize;
    let mut pos = 0usize;
    for r in done {
        let gap = r.start - pos;
        if out + gap >= limit {
            return pos + (limit - out);
        }
        out += gap;
        pos = r.start;
        // At most the JSON form: the placeholder and two quotes.
        let ph = placeholder(r.len()).len() + 2;
        if out + ph > limit {
            return pos;
        }
        out += ph;
        pos = r.end;
    }
    (pos + limit.saturating_sub(out)).min(src_len)
}

/// What the evidence rules need to know about the stored record.
struct EvidenceCtx<'a> {
    redactor: &'a Redactor,
    body: &'a [u8],
    /// A form body that is stored (not withheld).
    form: bool,
    /// The body bytes already scanned for raw non-form bytes.
    scanned: usize,
    /// The target's userinfo was replaced.
    has_userinfo: bool,
    view: &'a NormalisedView,
    request: &'a Request,
    target_done: &'a [Range<usize>],
    body_done: &'a [Range<usize>],
    header_state: &'a [HeaderState],
    withheld: bool,
    consumed: usize,
    has_spans: bool,
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end || (a.is_empty() && b.start <= a.start && a.start < b.end)
}

fn is_authorization(name: &[u8]) -> bool {
    name.len() >= 13
        && name
            .windows(13)
            .any(|w| w.eq_ignore_ascii_case(b"authorization"))
}

impl EvidenceCtx<'_> {
    /// The finding's field as stored: in a withheld body a field's name was
    /// split from data that could not be read (JSON sent as a form, a coded
    /// body), so it can hold values; its name is replaced (C7).
    fn field_ref(&self, f: &Finding) -> FieldRef {
        let field = f.field();
        let tainted = self.field(f).is_some_and(|(i, _)| self.form_tainted(i));
        let body_kind = matches!(
            field.kind(),
            LocationKind::Form
                | LocationKind::FormName
                | LocationKind::Json
                | LocationKind::JsonName
                | LocationKind::Multipart
                | LocationKind::MultipartName
                | LocationKind::MultipartFilename
        );
        // A name at the length limit was cut (or nearly): the full name was
        // too long to check, so it is not stored either.
        let long = !self.redactor.off && field.name().len() + 4 > MAX_NAME;
        if ((self.withheld || tainted) && body_kind || long) && !field.name().is_empty() {
            let name = placeholder(field.name().len());
            if let Ok(r) = FieldRef::new(field.kind(), name.into_bytes()) {
                return r;
            }
        }
        field.clone()
    }

    /// The finding's field: the first field it names whose decoded value
    /// holds the range, else the first field it names.
    fn field(&self, f: &Finding) -> Option<(usize, &Field)> {
        let fields = self.view.fields();
        let mut first = None;
        for (i, field) in fields.iter().enumerate() {
            if f.field().matches(field) {
                if f.range().end <= field.decoded.len() {
                    return Some((i, field));
                }
                first.get_or_insert((i, field));
            }
        }
        first
    }

    /// Whether body field `i` of a stored form body lies beyond the scanned
    /// part and its raw bytes (or its name's) hold a byte no form serializer
    /// sends raw: then the field was not split as meant, and it is treated
    /// like a field of a withheld body.
    fn form_tainted(&self, i: usize) -> bool {
        if !self.form || !self.has_spans {
            return false;
        }
        let Some(span) = self.view.span(i) else {
            return false;
        };
        if span.source != SpanSource::Body || span.raw.end <= self.scanned {
            return false;
        }
        let fields = self.view.fields();
        let name = (fields[i].kind == LocationKind::Form && i > 0)
            .then(|| self.view.span(i - 1))
            .flatten()
            .filter(|_| fields[i - 1].kind == LocationKind::FormName);
        [Some(span), name].into_iter().flatten().any(|s| {
            s.raw.len() > MAX_FIELD_SCAN || self.body.get(s.raw).is_some_and(has_not_form_byte)
        })
    }

    /// The evidence of a finding (C7 "Evidence"), when its field is not
    /// readable in full in the record and evidence is allowed for it.
    fn evidence(&self, f: &Finding) -> Option<Evidence> {
        if f.class() == Finding::BUDGET_CLASS {
            return None;
        }
        let kind = f.field().kind();
        if matches!(kind, LocationKind::Cookie | LocationKind::CookieName)
            || (kind == LocationKind::Header && is_authorization(f.field().name()))
        {
            return None;
        }
        let (i, field) = self.field(f)?;
        if self.form_tainted(i) {
            return None;
        }
        let span = if self.has_spans {
            self.view.span(i)?
        } else {
            return None;
        };
        // A withheld body was withheld because where its secrets are cannot
        // be told: any window into it, even the range alone, could hold one
        // (C7 "Evidence").
        if span.source == SpanSource::Body && self.withheld {
            return None;
        }
        let overflow = field.kind == LocationKind::BodyRaw && span.source != SpanSource::Body;
        // A path holding replaced userinfo, or a header with part of its
        // value replaced: a window over the decoded value would show the
        // replaced bytes again (C7 "Evidence").
        if field.kind == LocationKind::Path && self.has_userinfo {
            return None;
        }
        if let SpanSource::Header(h) = span.source
            && !overflow
            && self.header_state.get(h) == Some(&HeaderState::Altered)
        {
            return None;
        }
        let readable = match span.source {
            _ if overflow => false,
            SpanSource::Target => !self.target_done.iter().any(|d| overlaps(&span.raw, d)),
            SpanSource::Header(h) => self.header_state.get(h) == Some(&HeaderState::Kept),
            SpanSource::Body => {
                !self.withheld
                    && span.raw.end <= self.consumed
                    && !self.body_done.iter().any(|d| overlaps(&span.raw, d))
            }
        };
        if readable {
            return None;
        }
        let value = &field.decoded;
        let range = f.range().start.min(value.len())..f.range().end.min(value.len());
        // A field holding other fields' data (the overflow field, a body_raw)
        // gets the range alone, never widened.
        let window = if field.kind == LocationKind::BodyRaw {
            range.start..range.end.min(range.start + EVIDENCE_BYTES)
        } else {
            widen(range, value.len())
        };
        if overflow && self.overflow_window_touches_secret(field, &span, &window) {
            return None;
        }
        Some(Evidence {
            offset: window.start,
            bytes: value[window].to_vec(),
        })
    }

    /// Whether a window of the overflow field's decoded value overlaps data
    /// the record hides: a pair of the query rest whose name is sensitive,
    /// or the line of a header that is not stored as it was (a sensitive
    /// name, `Cookie`, `Authorization`, a URL header with replaced parts).
    /// The overflow data is the rest of the query, then `name: value` lines
    /// joined by CRLF (C5 "Limits"); a line's decoded offsets are those of
    /// the decoded raw bytes before it, since no escape spans a CRLF.
    fn overflow_window_touches_secret(
        &self,
        field: &Field,
        span: &FieldSpan,
        window: &Range<usize>,
    ) -> bool {
        let headers = &self.request.headers;
        let hidden = |i: usize| self.header_state.get(i) != Some(&HeaderState::Kept);
        // Raw ranges of the hidden data within `field.raw`.
        let mut lines = Vec::new();
        let (mut pos, first) = match span.source {
            SpanSource::Target => {
                let rest = &field.raw[..span.raw.len().min(field.raw.len())];
                let mut s = 0;
                loop {
                    let e = rest[s..]
                        .iter()
                        .position(|&b| b == b'&')
                        .map_or(rest.len(), |i| s + i);
                    let pair = &rest[s..e];
                    let name = &pair[..pair.iter().position(|&b| b == b'=').unwrap_or(pair.len())];
                    if name.len() > MAX_NAME
                        || self
                            .redactor
                            .is_sensitive(&decode(LocationKind::Query, name))
                    {
                        lines.push(s..e);
                    }
                    if e == rest.len() {
                        break;
                    }
                    s = e + 1;
                }
                (span.raw.len(), 0)
            }
            SpanSource::Header(h) => {
                let hd = &headers[h];
                let len = hd.name.len() + 2 + (hd.value.len() - span.raw.start);
                if hidden(h) {
                    lines.push(0..len);
                }
                (len, h + 1)
            }
            SpanSource::Body => return false,
        };
        for (i, hd) in headers.iter().enumerate().skip(first) {
            if normaliser::SKIPPED_HEADERS
                .iter()
                .any(|s| hd.name.eq_ignore_ascii_case(s.as_bytes()))
            {
                continue;
            }
            let start = pos + 2;
            let end = start + hd.name.len() + 2 + hd.value.len();
            if hidden(i) {
                lines.push(start..end);
            }
            pos = end;
        }
        let decoded_at = |raw_pos: usize| {
            decode(
                LocationKind::BodyRaw,
                &field.raw[..raw_pos.min(field.raw.len())],
            )
            .len()
        };
        lines.iter().any(|l| {
            let d = decoded_at(l.start)..decoded_at(l.end);
            window.start < d.end && d.start < window.end
        })
    }
}

/// The evidence window for `range` in a value of `len` bytes: its first 256
/// bytes when it is that long, else widened by the same number of bytes on
/// each side to 256, shifted to stay inside the value, cut to the value.
pub fn widen(range: Range<usize>, len: usize) -> Range<usize> {
    if range.len() >= EVIDENCE_BYTES {
        return range.start..range.start + EVIDENCE_BYTES;
    }
    let extra = EVIDENCE_BYTES - range.len();
    let mut start = range.start.saturating_sub(extra / 2);
    let mut end = (start + EVIDENCE_BYTES).min(len);
    if end - start < EVIDENCE_BYTES {
        start = end.saturating_sub(EVIDENCE_BYTES);
        end = (start + EVIDENCE_BYTES).min(len);
    }
    start..end
}

#[cfg(test)]
pub(crate) mod tests;
