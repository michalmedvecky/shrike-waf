//! The normaliser: turns a request into the flat field list of spec 3.2.
//!
//! This is contract C5 (`dev-docs/contracts/normaliser.md`), which spells
//! out every choice made here for ambiguous input. In short:
//!
//! - **Order.** The `path` field first (always present, even when empty),
//!   then `query_name` and `query` for each query parameter, then one
//!   `header` field per header not on [`SKIPPED_HEADERS`], with `Cookie`
//!   headers split into `cookie_name` and `cookie` fields in their place,
//!   then the body's fields.
//! - **Decoding** is [`decode()`]. The path keeps its dot segments: `/a/../b`
//!   and `/a/%2e%2e/b` both decode to `/a/../b`, never to `/b`, so that the
//!   pipeline can refuse exceptions for such paths (issue #49).
//! - **Body** fields come from the `Content-Type` header:
//!   `application/x-www-form-urlencoded` gives `form_name` and `form`,
//!   `application/json` and `*/*+json` give `json_name` and `json`,
//!   `multipart/form-data` gives `multipart_name` and `multipart` or
//!   `multipart_filename`, anything else one `body_raw`.
//! - **Limits.** At most [`MAX_FIELDS`] fields and JSON depth
//!   [`MAX_JSON_DEPTH`]. When a limit is hit, or the body is malformed, the
//!   data that was not split into fields becomes one `body_raw` field and
//!   `partial_parse` is set. One slot is always kept for the body, so the
//!   fields before the body never take more than `MAX_FIELDS - 1`.
//! - **Ambiguity.** Where common backends could read the request
//!   differently (duplicate names, an unknown charset, a content coding,
//!   loose multipart framing), `partial_parse` is set; where they could find
//!   fields the normaliser does not, the data is also kept as `body_raw`.
//!
//! Work is linear in the size of the request and memory is bounded by a
//! small multiple of it: there is no recursion and no backtracking.

mod decode;
mod json;
mod multipart;

use std::collections::HashSet;
use std::ops::Range;

use bytes::Bytes;

pub use decode::decode;
use decode::decode_bytes;

use crate::normalised::{Field, FieldRef, FieldSpan, LocationKind, NormalisedView, SpanSource};
use crate::transaction::{BodyState, Header, Request};

/// The most fields a view holds, the `body_raw` field for data past the
/// limit included (spec 3.2 rule 4).
pub const MAX_FIELDS: usize = 512;

/// The deepest nesting of JSON arrays and objects that is split into fields
/// (spec 3.2 rule 4). A deeper value and everything after it become one
/// `body_raw` field.
pub const MAX_JSON_DEPTH: usize = 32;

/// The most percent-decoding rounds per value (spec 3.2 rule 1).
pub const MAX_DECODE_ROUNDS: usize = 3;

/// Header names that never become `header` fields, compared without regard
/// to ASCII case: transport headers whose values say how the message is
/// carried, not what it asks for (spec 3.2). `Cookie` is not on the list: it
/// becomes `cookie` fields instead of a `header` field.
pub const SKIPPED_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
];

/// Normalises a request from its parts (spec 3.2), without a
/// [`Transaction`](crate::Transaction).
///
/// `body` is used only when `body_state` is not [`BodyState::None`]. The
/// result is exactly what [`Transaction::parsed`](crate::Transaction::parsed)
/// returns for the same request and body. Only the target, the headers and
/// the body are read; the method, version and other request fields do not
/// change the fields.
pub fn normalise(request: &Request, body: &Bytes, body_state: BodyState) -> NormalisedView {
    build(request, body, body_state, None)
}

/// Builds a view. `headers_view`, when given, is the view built from the same
/// request before the body arrived: its fields are reused as they are.
pub(crate) fn build(
    request: &Request,
    body: &Bytes,
    body_state: BodyState,
    headers_view: Option<&NormalisedView>,
) -> NormalisedView {
    let mut out = Out::new();
    match headers_view {
        Some(view) if view.spans().len() == view.fields().len() => {
            out.fields.extend_from_slice(view.fields());
            out.spans.extend_from_slice(view.spans());
            out.partial = view.partial_parse();
        }
        // A view built by hand has no spans: build the header part anew.
        Some(_) | None => header_part(request, &mut out),
    }
    if body_state != BodyState::None && !body.is_empty() {
        body_part(request, body, body_state, &mut out);
    }
    NormalisedView::with_spans(out.fields, out.spans, out.partial)
}

/// The fields being collected.
pub(super) struct Out {
    fields: Vec<Field>,
    /// One span per field (contract C5 "Raw spans").
    spans: Vec<FieldSpan>,
    partial: bool,
    /// Ordinary fields are added while fewer than this many fields exist;
    /// the overflow `body_raw` field may take one more slot.
    limit: usize,
}

impl Out {
    fn new() -> Self {
        Out {
            fields: Vec::with_capacity(16),
            spans: Vec::with_capacity(16),
            partial: false,
            limit: MAX_FIELDS - 2,
        }
    }

    /// How many ordinary fields still fit.
    pub(super) fn room(&self) -> usize {
        self.limit.saturating_sub(self.fields.len())
    }

    pub(super) fn set_partial(&mut self) {
        self.partial = true;
    }

    /// How many fields exist.
    pub(super) fn len(&self) -> usize {
        self.fields.len()
    }

    /// Drops the fields from `len` on.
    pub(super) fn truncate(&mut self, len: usize) {
        self.fields.truncate(len);
        self.spans.truncate(len);
    }

    /// Sets the `value` range of field `i`'s span.
    pub(super) fn set_value_span(&mut self, i: usize, value: Range<usize>) {
        self.spans[i].value = Some(value);
    }

    /// Adds a field whose value is decoded here. `name` is already decoded
    /// and is cut to [`FieldRef::MAX_NAME_BYTES`] here.
    pub(super) fn push(&mut self, kind: LocationKind, name: Bytes, raw: Bytes, span: FieldSpan) {
        let (decoded, ambiguous) = decode_bytes(kind, &raw);
        self.partial |= ambiguous;
        self.push_decoded(kind, name, raw, decoded, span);
    }

    pub(super) fn push_decoded(
        &mut self,
        kind: LocationKind,
        mut name: Bytes,
        raw: Bytes,
        decoded: Bytes,
        span: FieldSpan,
    ) {
        debug_assert!(span.raw.start <= span.raw.end);
        self.spans.push(span);
        let len = FieldRef::truncated_name_len(&name);
        if len < name.len() {
            self.partial = true;
            name.truncate(len);
        }
        self.fields.push(Field {
            kind,
            name,
            raw,
            decoded,
        });
    }

    /// Adds a name field (`query_name`, `form_name`, `cookie_name` or
    /// `multipart_name`) from its raw bytes: named by its decoded value, which
    /// is returned. A name already in `seen` sets `partial_parse`: duplicate
    /// parameters are ambiguous input (spec 12.1).
    pub(super) fn push_name(
        &mut self,
        kind: LocationKind,
        raw: Bytes,
        seen: &mut Seen,
        span: FieldSpan,
    ) -> Bytes {
        let (decoded, ambiguous) = decode_bytes(kind, &raw);
        self.partial |= ambiguous;
        if !seen.insert(decoded.clone()) {
            self.partial = true;
        }
        self.push_decoded(kind, decoded.clone(), raw, decoded.clone(), span);
        decoded
    }

    /// Adds the `body_raw` field for data that was not split into fields
    /// (left out when empty) and sets `partial_parse`. `span` covers the
    /// data from where it starts to the end of its source.
    pub(super) fn overflow(&mut self, raw: Bytes, span: FieldSpan) {
        self.partial = true;
        if !raw.is_empty() {
            self.push(LocationKind::BodyRaw, Bytes::new(), raw, span);
        }
    }
}

/// The names seen so far in one scope, to find duplicates: a linear scan
/// while there are few (most requests), a hash set after.
#[derive(Default)]
pub(super) struct Seen {
    few: Vec<Bytes>,
    many: HashSet<Bytes>,
}

impl Seen {
    const FEW: usize = 16;

    /// Records `name`; false when it was seen before.
    fn insert(&mut self, name: Bytes) -> bool {
        if self.many.is_empty() {
            if self.few.contains(&name) {
                return false;
            }
            if self.few.len() < Self::FEW {
                self.few.push(name);
                return true;
            }
            self.many.extend(self.few.drain(..));
        }
        self.many.insert(name)
    }
}

fn is_skipped(name: &[u8]) -> bool {
    SKIPPED_HEADERS
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s.as_bytes()))
}

/// The path, query and header fields.
fn header_part(request: &Request, out: &mut Out) {
    let target = &request.target;
    let q = target.iter().position(|&b| b == b'?');
    let path_end = q.unwrap_or(target.len());
    out.push(
        LocationKind::Path,
        Bytes::new(),
        target.slice(..path_end),
        FieldSpan::new(SpanSource::Target, 0..path_end),
    );

    // Once the limit is hit, the rest of the query and the remaining headers
    // are collected here and become one `body_raw` field, whose span starts
    // where the rest starts.
    let mut rest: Option<(Vec<u8>, FieldSpan)> = None;
    if let Some(q) = q {
        let query = target.slice(q + 1..);
        let kinds = (LocationKind::QueryName, LocationKind::Query);
        if let Some(at) = parameters(&query, kinds, (SpanSource::Target, q + 1), out) {
            let span = FieldSpan::new(SpanSource::Target, q + 1 + at..target.len());
            rest = Some((query[at..].to_vec(), span));
        }
    }
    // Cookie names seen in every `Cookie` header.
    let mut cookie_names = Seen::default();
    for (i, header) in request.headers.iter().enumerate() {
        if is_skipped(&header.name) {
            continue;
        }
        if let Some((buf, _)) = rest.as_mut() {
            append_header(buf, &header.name, &header.value);
            continue;
        }
        let whole = FieldSpan::new(SpanSource::Header(i), 0..header.value.len());
        if header.name.eq_ignore_ascii_case(b"cookie") {
            if let Some(at) = cookies(&header.value, i, &mut cookie_names, out) {
                let mut buf = Vec::new();
                append_header(&mut buf, &header.name, &header.value[at..]);
                let span = FieldSpan::new(SpanSource::Header(i), at..header.value.len());
                rest = Some((buf, span));
            }
        } else if out.room() == 0 {
            let mut buf = Vec::new();
            append_header(&mut buf, &header.name, &header.value);
            rest = Some((buf, whole));
        } else {
            let Header { name, value } = header;
            let (decoded_name, ambiguous) = decode_bytes(LocationKind::Header, name);
            out.partial |= ambiguous;
            out.push(LocationKind::Header, decoded_name, value.clone(), whole);
        }
    }
    if let Some((buf, span)) = rest {
        out.overflow(Bytes::from(buf), span);
    }
}

/// Appends `name: value` to the overflow data, after a CRLF unless it is the
/// first entry.
fn append_header(buf: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    if !buf.is_empty() {
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(name);
    buf.extend_from_slice(b": ");
    buf.extend_from_slice(value);
}

/// Splits `name=value&...` (a query string or a form body) into fields.
/// Pairs are separated by `&` only; empty pairs are skipped; a pair without
/// `=` has an empty value. Each pair gives a name field and a value field,
/// both named by the decoded name; a repeated name sets `partial_parse`.
/// `(source, base)` says where `src` starts in the request, for the spans.
/// Returns the offset of the first pair that did not fit, if any.
fn parameters(
    src: &Bytes,
    (name_kind, value_kind): (LocationKind, LocationKind),
    (source, base): (SpanSource, usize),
    out: &mut Out,
) -> Option<usize> {
    let mut seen = Seen::default();
    let mut start = 0;
    while start < src.len() {
        let end = src[start..]
            .iter()
            .position(|&b| b == b'&')
            .map_or(src.len(), |i| start + i);
        if end > start {
            if out.room() < 2 {
                return Some(start);
            }
            let (name, value) = match src[start..end].iter().position(|&b| b == b'=') {
                Some(eq) => (start..start + eq, start + eq + 1..end),
                None => (start..end, end..end),
            };
            let span = |r: &Range<usize>| FieldSpan::new(source, base + r.start..base + r.end);
            let name_span = span(&name);
            let decoded_name = out.push_name(name_kind, src.slice(name), &mut seen, name_span);
            let value_span = span(&value);
            out.push(value_kind, decoded_name, src.slice(value), value_span);
        }
        start = end + 1;
    }
    None
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// `(start, end)` of `s[start..end]` without leading and trailing spaces and
/// tabs.
fn trim(s: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && is_ows(s[start]) {
        start += 1;
    }
    while end > start && is_ows(s[end - 1]) {
        end -= 1;
    }
    (start, end)
}

/// Splits a `Cookie` header value into `cookie_name` and `cookie` fields:
/// pairs separated by `;`, spaces and tabs around names and values trimmed,
/// a pair without `=` is a value with an empty name (RFC 6265bis). A name in
/// `seen` (from this or an earlier `Cookie` header) sets `partial_parse`.
/// `index` is the header's index, for the spans. Returns the offset of the
/// first pair that did not fit, if any.
fn cookies(value: &Bytes, index: usize, seen: &mut Seen, out: &mut Out) -> Option<usize> {
    let mut start = 0;
    while start < value.len() {
        let end = value[start..]
            .iter()
            .position(|&b| b == b';')
            .map_or(value.len(), |i| start + i);
        let (s, e) = trim(value, start, end);
        if e > s {
            if out.room() < 2 {
                return Some(s);
            }
            let (name, val) = match value[s..e].iter().position(|&b| b == b'=') {
                Some(eq) => {
                    let (ns, ne) = trim(value, s, s + eq);
                    let (vs, ve) = trim(value, s + eq + 1, e);
                    (ns..ne, vs..ve)
                }
                None => (s..s, s..e),
            };
            let source = SpanSource::Header(index);
            let name_span = FieldSpan::new(source, name.clone());
            let decoded_name =
                out.push_name(LocationKind::CookieName, value.slice(name), seen, name_span);
            let val_span = FieldSpan::new(source, val.clone());
            out.push(
                LocationKind::Cookie,
                decoded_name,
                value.slice(val),
                val_span,
            );
        }
        start = end + 1;
    }
    None
}

/// What the body is, by its `Content-Type` header.
enum BodyKind {
    Form,
    Json,
    /// The boundary.
    Multipart(Bytes),
    Raw,
    /// More than one `Content-Type` header, a media type that parsers cut
    /// differently, or `multipart/form-data` without one clear boundary: one
    /// `body_raw` field and `partial_parse`.
    Ambiguous,
}

/// The charsets whose bytes the normaliser reads as they are.
const KNOWN_CHARSETS: [&str; 3] = ["utf-8", "us-ascii", "iso-8859-1"];

/// Whether a `Content-Type` value (of the request or of a multipart part)
/// has parameters that parse and at most one `charset`, which is one of
/// [`KNOWN_CHARSETS`]. Any other charset (`ibm037`, `utf-16`, `utf-7`)
/// means the bytes do not say what the backend reads, so the caller sets
/// `partial_parse`.
pub(super) fn charset_known(value: &[u8]) -> bool {
    let semi = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    let Ok(params) = multipart::parameters(value, semi) else {
        return false;
    };
    let mut charsets = params
        .iter()
        .filter(|p| value[p.name.clone()].eq_ignore_ascii_case(b"charset"));
    match (charsets.next(), charsets.next()) {
        (None, _) => true,
        (Some(p), None) => {
            let v = &value[p.value.clone()];
            !p.backslash
                && KNOWN_CHARSETS
                    .iter()
                    .any(|c| v.eq_ignore_ascii_case(c.as_bytes()))
        }
        _ => false,
    }
}

/// Whether `needle` (lowercase ASCII) occurs in `hay` at `at`, without regard
/// to ASCII case.
fn at_ignore_case(hay: &[u8], at: usize, needle: &[u8]) -> bool {
    hay.get(at..at + needle.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(needle))
}

fn body_kind(request: &Request) -> BodyKind {
    let mut types = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(b"content-type"));
    let Some(ct) = types.next() else {
        return BodyKind::Raw;
    };
    if types.next().is_some() {
        return BodyKind::Ambiguous;
    }
    let value = &ct.value;
    let semi = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    let (s, e) = trim(value, 0, semi);
    let media = &value[s..e];
    // PHP (`main/SAPI.c`) cuts the media type at `;`, `,` or a space, so
    // `multipart/form-data, boundary=x` is multipart there and not here.
    let php_end = value[s..]
        .iter()
        .position(|&b| matches!(b, b';' | b',' | b' ' | b'\t'))
        .map_or(value.len(), |i| s + i);
    if value[s..php_end] != *media {
        return BodyKind::Ambiguous;
    }
    if media.eq_ignore_ascii_case(b"application/x-www-form-urlencoded") {
        BodyKind::Form
    } else if media.eq_ignore_ascii_case(b"application/json")
        || (media.len() > 5
            && media[media.len() - 5..].eq_ignore_ascii_case(b"+json")
            && media.contains(&b'/'))
    {
        BodyKind::Json
    } else if media.eq_ignore_ascii_case(b"multipart/form-data") {
        multipart_boundary(value, semi)
    } else {
        BodyKind::Raw
    }
}

/// The boundary of a `multipart/form-data` content type, when there is
/// exactly one usable `boundary` parameter and the word `boundary` occurs
/// nowhere else: PHP takes the first `boundary` anywhere in the value
/// (`xboundary=a; boundary=b` gives `a`) and ends an unquoted value at `,`.
fn multipart_boundary(value: &Bytes, semi: usize) -> BodyKind {
    let Ok(params) = multipart::parameters(value, semi) else {
        return BodyKind::Ambiguous;
    };
    let mut boundaries = params
        .iter()
        .filter(|p| value[p.name.clone()].eq_ignore_ascii_case(b"boundary"));
    let (Some(p), None) = (boundaries.next(), boundaries.next()) else {
        return BodyKind::Ambiguous;
    };
    let v = &value[p.value.clone()];
    let quoted = value[p.value.start - 1] == b'"';
    // RFC 2046 boundaries hold no CR or LF; the multipart parser relies on
    // that to stay linear.
    if !(1..=70).contains(&v.len())
        || p.backslash
        || (!quoted && v.contains(&b','))
        || v.iter().any(|&c| c == b'\r' || c == b'\n')
    {
        return BodyKind::Ambiguous;
    }
    let stray = (0..value.len()).any(|i| {
        at_ignore_case(value, i, b"boundary")
            && i != p.name.start
            && !(p.value.start <= i && i + 8 <= p.value.end)
    });
    if stray {
        return BodyKind::Ambiguous;
    }
    BodyKind::Multipart(value.slice(p.value.clone()))
}

/// Whether the body's bytes are what the backend reads as text: no
/// `Content-Encoding` other than `identity`, and every `Content-Type` has a
/// known charset (or none) and parameters that parse (C5 "Body"). When this
/// is false and the request has a body, the normaliser sets `partial_parse`
/// and splits the bytes as they are, so names in them may not be the names
/// the backend sees. Event redaction (contract C7) withholds such bodies.
pub fn body_coding_known(request: &Request) -> bool {
    request.headers.iter().all(|h| {
        if h.name.eq_ignore_ascii_case(b"content-encoding") {
            let (s, e) = trim(&h.value, 0, h.value.len());
            h.value[s..e].eq_ignore_ascii_case(b"identity")
        } else if h.name.eq_ignore_ascii_case(b"content-type") {
            charset_known(&h.value)
        } else {
            true
        }
    })
}

/// Whether any of the request's `Content-Type` headers has a media type for
/// which `pred` holds, cut as C5 "Body" cuts it (at `;`) or where PHP cuts
/// it (`;`, `,`, space or tab).
fn any_media_type(request: &Request, pred: impl Fn(&[u8]) -> bool) -> bool {
    request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(b"content-type"))
        .any(|h| {
            let v = &h.value;
            let (s, _) = trim(v, 0, v.len());
            let cut = |stops: &[u8]| {
                let end = v[s..]
                    .iter()
                    .position(|b| stops.contains(b))
                    .map_or(v.len(), |i| s + i);
                let (s, e) = trim(v, s, end);
                &v[s..e]
            };
            pred(cut(b";")) || pred(cut(b"; ,\t"))
        })
}

/// Whether the request's `Content-Type` (any of them, when there are
/// several) names a body the normaliser splits by names: a form, JSON or
/// `multipart/form-data`, compared as C5 "Body" does, with the media type
/// also cut where PHP cuts it (`;`, `,`, space or tab).
pub fn body_has_names(request: &Request) -> bool {
    any_media_type(request, |media| {
        media.eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
            || media.eq_ignore_ascii_case(b"application/json")
            || media.eq_ignore_ascii_case(b"multipart/form-data")
            || (media.len() > 5
                && media[media.len() - 5..].eq_ignore_ascii_case(b"+json")
                && media.contains(&b'/'))
    })
}

/// Whether the request's `Content-Type` (any of them) is
/// `application/x-www-form-urlencoded`, cut as [`body_has_names`] cuts it.
pub fn body_is_form(request: &Request) -> bool {
    any_media_type(request, |media| {
        media.eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
    })
}

/// The body's fields.
fn body_part(request: &Request, body: &Bytes, state: BodyState, out: &mut Out) {
    out.limit = MAX_FIELDS - 1;
    for h in &request.headers {
        // Fields are split from the bytes as sent: a body sent with any
        // content coding (`gzip`, `br`) or an unknown charset is not what the
        // backend reads.
        if h.name.eq_ignore_ascii_case(b"content-encoding") {
            let (s, e) = trim(&h.value, 0, h.value.len());
            if !h.value[s..e].eq_ignore_ascii_case(b"identity") {
                out.set_partial();
            }
        } else if h.name.eq_ignore_ascii_case(b"content-type") && !charset_known(&h.value) {
            out.set_partial();
        }
    }
    match body_kind(request) {
        BodyKind::Form => {
            let kinds = (LocationKind::FormName, LocationKind::Form);
            if let Some(at) = parameters(body, kinds, (SpanSource::Body, 0), out) {
                out.overflow(body.slice(at..), body_span(at..body.len()));
            }
        }
        BodyKind::Json => json::parse(body, out),
        BodyKind::Multipart(boundary) => {
            multipart::parse(body, &boundary, state == BodyState::Complete, out);
        }
        // The fields before the body never take the last slot.
        BodyKind::Raw => out.push(
            LocationKind::BodyRaw,
            Bytes::new(),
            body.clone(),
            body_span(0..body.len()),
        ),
        BodyKind::Ambiguous => {
            out.set_partial();
            out.push(
                LocationKind::BodyRaw,
                Bytes::new(),
                body.clone(),
                body_span(0..body.len()),
            );
        }
    }
}

/// A span in the body.
pub(super) fn body_span(raw: Range<usize>) -> FieldSpan {
    FieldSpan::new(SpanSource::Body, raw)
}

#[cfg(test)]
mod tests;
