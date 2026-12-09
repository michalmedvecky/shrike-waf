//! Redaction (contract C7 "Redaction"): builds the stored [`Event`] of a
//! finished transaction, with every value whose name is sensitive replaced
//! by the placeholder, data that cannot be checked by name withheld, and
//! evidence windows for findings whose field is not readable in the record.
//!
//! Redaction never parses the request: it replaces the raw spans the
//! normaliser reported for each field (C5 "Raw spans"). The one exception,
//! `Referer`, is split by the normaliser itself (its value is normalised as
//! a target), not by a second parser.

use std::ops::Range;

use bytes::Bytes;
use shrike_core::normaliser::{self, decode};
use shrike_core::pipeline::Report;
use shrike_core::{
    BodyState, Field, FieldSpan, Finding, HttpVersion, LocationKind, NormalisedView, Request,
    SpanSource, Transaction,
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

/// The evidence window (spec 6.7, C4 fixed limits).
pub const EVIDENCE_BYTES: usize = 256;

/// The redaction settings: the sensitive names and the body prefix size.
#[derive(Debug, Clone)]
pub struct Redactor {
    /// The sensitive strings, compared form: lowercase, without `-` and `_`.
    names: Vec<Vec<u8>>,
    capture_body_bytes: usize,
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
        }
    }

    /// The body prefix size.
    pub fn capture_body_bytes(&self) -> usize {
        self.capture_body_bytes
    }

    /// Whether a (decoded) name is sensitive: after removing `-` and `_` and
    /// folding ASCII case, it contains one of the strings.
    pub fn is_sensitive(&self, name: &[u8]) -> bool {
        let mut buf = Vec::with_capacity(name.len());
        fold(name, &mut buf);
        self.names
            .iter()
            .any(|n| buf.len() >= n.len() && buf.windows(n.len()).any(|w| w == n.as_slice()))
    }

    /// Whether a raw header name is sensitive; header names are decoded like
    /// values (C5) before they are compared.
    fn header_sensitive(&self, raw: &[u8]) -> bool {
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

        let mut work = Work::default();
        if has_spans {
            self.collect(view, &mut work);
        } else if let Some(q) = request.target.iter().position(|&b| b == b'?') {
            // A view without spans cannot be checked: the whole query goes.
            work.target.push(Repl::plain(q + 1..request.target.len()));
            work.body_unchecked = true;
        }
        userinfo(&request.target, &mut work.target);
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
            } else if h.name.eq_ignore_ascii_case(b"referer") {
                let value = self.referer(&h.value);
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
        let withheld = has_body
            && normaliser::body_has_names(request)
            && (work.body_unchecked || !normaliser::body_coding_known(request));
        let (prefix, body_done, consumed) = if !has_body || withheld {
            (Vec::new(), Vec::new(), 0)
        } else {
            let (mut out, done) = apply(body, &mut work.body, self.capture_body_bytes);
            let consumed = consumed_up_to(&done, body.len(), self.capture_body_bytes);
            out.truncate(self.capture_body_bytes);
            (out, done, consumed)
        };
        let size_bytes = match state {
            BodyState::Complete => Some(body.len() as u64),
            BodyState::Truncated => request.content_length,
            BodyState::None if !request.has_body => Some(0),
            BodyState::None => request.content_length,
        };

        let ctx = EvidenceCtx {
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
                            field: f.field().clone(),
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
        let decoded_path = view
            .fields()
            .first()
            .filter(|f| f.kind == LocationKind::Path)
            .map(|f| f.decoded.to_vec())
            .unwrap_or_default();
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
        for (i, f) in fields.iter().enumerate() {
            let Some(span) = view.span(i) else {
                continue;
            };
            match (span.source, f.kind) {
                (SpanSource::Target, LocationKind::Query) if self.is_sensitive(&f.name) => {
                    work.target.push(Repl::plain(span.raw));
                }
                // The query overflow: the rest of the target, from where it
                // starts, is one placeholder.
                (SpanSource::Target, LocationKind::BodyRaw) => {
                    work.target.push(Repl::plain(span.raw))
                }
                (SpanSource::Body, LocationKind::BodyRaw) => work.body_unchecked = true,
                (SpanSource::Body, LocationKind::Form | LocationKind::Multipart)
                    if self.is_sensitive(&f.name) =>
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

    /// The `Referer` value with sensitive query values replaced, split by the
    /// normaliser's own query code.
    fn referer(&self, value: &Bytes) -> Vec<u8> {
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
    /// Part of the value replaced (`Referer`).
    Altered,
}

/// The userinfo of an absolute-form target: the bytes between `://` and
/// the last `@` of the authority (which ends at the first `/`, `?` or `#`).
fn userinfo(target: &[u8], out: &mut Vec<Repl>) {
    let Some(sep) = target.windows(3).position(|w| w == b"://") else {
        return;
    };
    let scheme = &target[..sep];
    let valid_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    if !valid_scheme {
        return;
    }
    let start = sep + 3;
    let end = target[start..]
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .map_or(target.len(), |i| start + i);
    if let Some(at) = target[start..end].iter().rposition(|&c| c == b'@') {
        out.push(Repl::plain(start..start + at));
    }
}

/// Applies the replacements to `src`, outermost first (a range inside an
/// earlier one is ignored), and stops once the output holds `limit` bytes.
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
        if r.range.start < pos || r.range.end > src.len() {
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
        let span = if self.has_spans {
            self.view.span(i)?
        } else {
            return None;
        };
        let overflow = field.kind == LocationKind::BodyRaw && span.source != SpanSource::Body;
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
        // A field holding other fields' data (the overflow field, a body_raw
        // of a withheld body) gets the range alone, never widened.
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

    /// Whether a window of the overflow field's decoded value overlaps the
    /// line of a `Cookie` or `Authorization` header. The overflow data is
    /// the rest of the query, then `name: value` lines joined by CRLF (C5
    /// "Limits"); a line's decoded offsets are those of the decoded raw
    /// bytes before it, since no escape spans a CRLF.
    fn overflow_window_touches_secret(
        &self,
        field: &Field,
        span: &FieldSpan,
        window: &Range<usize>,
    ) -> bool {
        let headers = &self.request.headers;
        let secret = |name: &[u8]| name.eq_ignore_ascii_case(b"cookie") || is_authorization(name);
        // Raw ranges of the secret lines within `field.raw`.
        let mut lines = Vec::new();
        let (mut pos, first) = match span.source {
            SpanSource::Target => (span.raw.len(), 0),
            SpanSource::Header(h) => {
                let hd = &headers[h];
                let len = hd.name.len() + 2 + (hd.value.len() - span.raw.start);
                if secret(&hd.name) {
                    lines.push(0..len);
                }
                (len, h + 1)
            }
            SpanSource::Body => return false,
        };
        for hd in headers.iter().skip(first) {
            if normaliser::SKIPPED_HEADERS
                .iter()
                .any(|s| hd.name.eq_ignore_ascii_case(s.as_bytes()))
            {
                continue;
            }
            let start = pos + 2;
            let end = start + hd.name.len() + 2 + hd.value.len();
            if secret(&hd.name) {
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
