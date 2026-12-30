//! The normalised view: the flat list of fields engines inspect (spec 3.2).
//!
//! This module defines the types. The normaliser that fills them is in
//! [`normaliser`](crate::normaliser) (contract C5).

use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Range;

use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::transaction::{BodyState, Request};

/// The version of the normaliser's output.
///
/// Raised on any change to the fields the normaliser produces. Model bundles
/// record the version they were trained with, and an engine refuses a bundle
/// whose version differs (spec 9.3). 0 meant "no normaliser yet" (empty
/// views); 2 is the first normaliser that shipped (work package W3, contract
/// C5; 1 was its first review round, never used to train a model); 3 folds
/// fullwidth ASCII (decision 0021).
pub const NORMALISER_VERSION: u32 = 3;

/// Where in the request a field comes from (spec 3.2).
///
/// Serialized as its lowercase name, such as `"query_name"`. Each kind also
/// has a fixed numeric id ([`as_u8`](Self::as_u8)) shared with the model's
/// location tokens and the Python bindings.
///
/// Non-exhaustive: later milestones may add kinds (spec 3.2 lists the MVP
/// set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LocationKind {
    /// The request path, as one field with an empty name.
    Path,
    /// A query parameter value, named by the parameter name.
    Query,
    /// A query parameter name, as a field of its own.
    QueryName,
    /// A header value, named by the header name; transport headers such as
    /// `Host` and `Content-Length` are skipped. Header names compare without
    /// regard to ASCII case (see [`FieldRef`]).
    Header,
    /// A cookie value, named by the cookie name.
    Cookie,
    /// A parameter value of an `application/x-www-form-urlencoded` body.
    Form,
    /// A parameter name of an `application/x-www-form-urlencoded` body.
    FormName,
    /// A string leaf of a JSON body, named by its path, such as
    /// `user.address[0].city`.
    Json,
    /// A key of a JSON body.
    JsonName,
    /// The content of a text part of a `multipart/form-data` body, named by
    /// the part's name. File contents are not inspected in the MVP, unless
    /// the part is not unambiguously a file (contract C5).
    Multipart,
    /// The body as one field with an empty name, when its content type is
    /// none of the above, or the rest of the request once a limit was hit.
    BodyRaw,
    /// A cookie name, as a field of its own (like `query_name`).
    CookieName,
    /// The name of a `multipart/form-data` part, as a field of its own (like
    /// `form_name`).
    MultipartName,
    /// The filename of a `multipart/form-data` file part, named by the part's
    /// name.
    MultipartFilename,
}

impl LocationKind {
    /// Every location kind, in the order of their ids.
    pub const ALL: [LocationKind; 14] = [
        LocationKind::Path,
        LocationKind::Query,
        LocationKind::QueryName,
        LocationKind::Header,
        LocationKind::Cookie,
        LocationKind::Form,
        LocationKind::FormName,
        LocationKind::Json,
        LocationKind::JsonName,
        LocationKind::Multipart,
        LocationKind::BodyRaw,
        LocationKind::CookieName,
        LocationKind::MultipartName,
        LocationKind::MultipartFilename,
    ];

    /// The name used in config, API and events.
    pub const fn as_str(self) -> &'static str {
        match self {
            LocationKind::Path => "path",
            LocationKind::Query => "query",
            LocationKind::QueryName => "query_name",
            LocationKind::Header => "header",
            LocationKind::Cookie => "cookie",
            LocationKind::Form => "form",
            LocationKind::FormName => "form_name",
            LocationKind::Json => "json",
            LocationKind::JsonName => "json_name",
            LocationKind::Multipart => "multipart",
            LocationKind::BodyRaw => "body_raw",
            LocationKind::CookieName => "cookie_name",
            LocationKind::MultipartName => "multipart_name",
            LocationKind::MultipartFilename => "multipart_filename",
        }
    }

    /// The kind's fixed numeric id: `path` 0, `query` 1, `query_name` 2,
    /// `header` 3, `cookie` 4, `form` 5, `form_name` 6, `json` 7,
    /// `json_name` 8, `multipart` 9, `body_raw` 10, `cookie_name` 11,
    /// `multipart_name` 12, `multipart_filename` 13.
    ///
    /// The ids are shared with the model's location tokens (spec 9.2) and the
    /// Python bindings (spec 10.1). They are append-only: an id is never
    /// reused or renumbered, and a new kind takes the next free id.
    pub const fn as_u8(self) -> u8 {
        match self {
            LocationKind::Path => 0,
            LocationKind::Query => 1,
            LocationKind::QueryName => 2,
            LocationKind::Header => 3,
            LocationKind::Cookie => 4,
            LocationKind::Form => 5,
            LocationKind::FormName => 6,
            LocationKind::Json => 7,
            LocationKind::JsonName => 8,
            LocationKind::Multipart => 9,
            LocationKind::BodyRaw => 10,
            LocationKind::CookieName => 11,
            LocationKind::MultipartName => 12,
            LocationKind::MultipartFilename => 13,
        }
    }

    /// The kind with numeric id `id`, if there is one.
    pub const fn from_u8(id: u8) -> Option<Self> {
        if (id as usize) < Self::ALL.len() {
            Some(Self::ALL[id as usize])
        } else {
            None
        }
    }

    /// Whether names of this kind compare without regard to ASCII case. True
    /// for `header` only (RFC 9110 section 5.1).
    pub const fn case_insensitive_names(self) -> bool {
        matches!(self, LocationKind::Header)
    }

    fn names_equal(self, a: &[u8], b: &[u8]) -> bool {
        if self.case_insensitive_names() {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }
}

impl fmt::Display for LocationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One field of the normalised view.
///
/// All values are bytes: the normaliser never case-folds, never
/// Unicode-normalises beyond folding fullwidth ASCII (decision 0021), and
/// keeps invalid UTF-8 as it is. `Debug` prints the
/// kind and the lengths of the name and values, never their bytes (spec
/// 6.9).
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    /// Where the field comes from.
    pub kind: LocationKind,
    /// The field's name, decoded like its value, in its original case.
    /// Empty for `path` and `body_raw`.
    pub name: Bytes,
    /// The value as it appeared in the request.
    pub raw: Bytes,
    /// The value after decoding (spec 3.2). Engines inspect this, and finding
    /// ranges are offsets into it.
    pub decoded: Bytes,
}

impl Field {
    /// The reference that identifies this field.
    ///
    /// The normaliser keeps names within [`FieldRef::MAX_NAME_BYTES`]; a
    /// longer name in a field built by hand is cut here the same way the
    /// normaliser cuts it ([`FieldRef::truncated_name_len`]).
    pub fn field_ref(&self) -> FieldRef {
        let len = FieldRef::truncated_name_len(&self.name);
        FieldRef {
            kind: self.kind,
            name: self.name.slice(..len),
        }
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("kind", &self.kind)
            .field("name", &ByteLen(self.name.len()))
            .field("raw", &ByteLen(self.raw.len()))
            .field("decoded", &ByteLen(self.decoded.len()))
            .finish()
    }
}

/// Prints `<n bytes>` in place of a value that must not reach logs.
pub(crate) struct ByteLen(pub(crate) usize);

impl fmt::Debug for ByteLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

/// Identifies a field by location kind and name, in exceptions
/// (`exclude_field`) and findings.
///
/// **Matching.** Header names compare without regard to ASCII case (HTTP/2
/// sends `user-agent` where HTTP/1.1 clients send `User-Agent`); every other
/// name compares byte for byte. [`matches`](Self::matches), `PartialEq` and
/// `Hash` all follow this rule, so a set of `FieldRef`s deduplicates headers
/// correctly. The stored name keeps its original case.
///
/// **JSON.** `{"kind":"query","name":"id"}`. A name that is not valid UTF-8
/// is written as `{"kind":"query","name_base64":"…"}` instead (standard
/// base64 with padding), following the "Binary data" rule of
/// `dev-docs/conventions.md`: exactly one of `name` and `name_base64` is
/// present, and nothing is lost. Both forms are read.
///
/// **Length.** A name is at most [`MAX_NAME_BYTES`](Self::MAX_NAME_BYTES)
/// bytes, the API's limit; [`new`](Self::new) and deserializing reject
/// longer ones.
///
/// `Debug` prints the kind and the name's length only, because names come
/// from requests too (spec 6.9).
#[derive(Clone)]
pub struct FieldRef {
    kind: LocationKind,
    name: Bytes,
}

impl FieldRef {
    /// The longest field name, in bytes (the API's `maxLength`). The
    /// normaliser truncates longer names to it and sets `partial_parse`.
    pub const MAX_NAME_BYTES: usize = 1024;

    /// A reference to the field of `kind` named `name`, if the name is at
    /// most [`MAX_NAME_BYTES`](Self::MAX_NAME_BYTES) long.
    pub fn new(kind: LocationKind, name: impl Into<Bytes>) -> Result<Self, InvalidFieldRef> {
        let name = name.into();
        if name.len() > Self::MAX_NAME_BYTES {
            return Err(InvalidFieldRef(name.len()));
        }
        Ok(FieldRef { kind, name })
    }

    /// The length a name is cut to so it fits
    /// [`MAX_NAME_BYTES`](Self::MAX_NAME_BYTES): the name's own length if it
    /// fits; otherwise, for a name that is valid UTF-8, the last character
    /// boundary at or before the limit, so it stays text; for any other name,
    /// the limit itself.
    pub fn truncated_name_len(name: &[u8]) -> usize {
        if name.len() <= Self::MAX_NAME_BYTES {
            return name.len();
        }
        match std::str::from_utf8(name) {
            Ok(s) => (0..=Self::MAX_NAME_BYTES)
                .rev()
                .find(|&i| s.is_char_boundary(i))
                .unwrap_or(0),
            Err(_) => Self::MAX_NAME_BYTES,
        }
    }

    /// The location kind.
    pub fn kind(&self) -> LocationKind {
        self.kind
    }

    /// The field name in its original case; empty for `path` and `body_raw`.
    pub fn name(&self) -> &Bytes {
        &self.name
    }

    /// Whether `field` is the field this reference names: same kind and the
    /// same name, ignoring ASCII case for headers.
    pub fn matches(&self, field: &Field) -> bool {
        self.kind == field.kind && self.kind.names_equal(&self.name, &field.name)
    }
}

impl fmt::Debug for FieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldRef")
            .field("kind", &self.kind)
            .field("name", &ByteLen(self.name.len()))
            .finish()
    }
}

impl PartialEq for FieldRef {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.kind.names_equal(&self.name, &other.name)
    }
}

impl Eq for FieldRef {}

impl Hash for FieldRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.kind.hash(state);
        state.write_usize(self.name.len());
        if self.kind.case_insensitive_names() {
            self.name
                .iter()
                .for_each(|b| state.write_u8(b.to_ascii_lowercase()));
        } else {
            state.write(&self.name);
        }
    }
}

#[derive(Serialize, Deserialize)]
struct FieldRefJson<'a> {
    kind: LocationKind,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    name: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_base64: Option<String>,
}

impl Serialize for FieldRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let json = match std::str::from_utf8(&self.name) {
            Ok(s) => FieldRefJson {
                kind: self.kind,
                name: Some(s.into()),
                name_base64: None,
            },
            Err(_) => FieldRefJson {
                kind: self.kind,
                name: None,
                name_base64: Some(crate::base64::encode(&self.name)),
            },
        };
        json.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FieldRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let json = FieldRefJson::deserialize(deserializer)?;
        let name = match (json.name, json.name_base64) {
            (Some(name), None) => Bytes::from(name.into_owned()),
            (None, Some(b64)) => crate::base64::decode(&b64)
                .map(Bytes::from)
                .ok_or_else(|| D::Error::custom("name_base64 is not valid padded base64"))?,
            _ => {
                return Err(D::Error::custom(
                    "field reference needs exactly one of name and name_base64",
                ));
            }
        };
        FieldRef::new(json.kind, name).map_err(D::Error::custom)
    }
}

/// The error returned for a field name longer than
/// [`FieldRef::MAX_NAME_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidFieldRef(usize);

impl fmt::Display for InvalidFieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid field reference: name is {} bytes, at most {} allowed",
            self.0,
            FieldRef::MAX_NAME_BYTES
        )
    }
}

impl std::error::Error for InvalidFieldRef {}

/// The part of the request a field's raw bytes come from (contract C5
/// "Raw spans").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpanSource {
    /// The request target as received.
    Target,
    /// The value of the header with this index in received order, skipped
    /// headers counted (the index of an event's `headers` array).
    Header(usize),
    /// The body as received.
    Body,
}

/// Where a field's raw bytes are in the request (contract C5 "Raw spans"),
/// for event redaction (contract C7), which replaces exactly these bytes.
///
/// Ranges are half-open byte offsets into the [`source`](Self::source).
/// `Debug` prints offsets only, never request bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldSpan {
    /// Where the bytes are.
    pub source: SpanSource,
    /// The field's raw bytes. For a `header` field the header's whole value;
    /// for the overflow `body_raw` field (C5 "Limits"), from where it starts
    /// to the end of its source.
    pub raw: Range<usize>,
    /// For `json_name`, the key's whole value as written (a string with its
    /// quotes, a number, a literal, an object or an array), when the value
    /// was read to its end. For `multipart_filename`, the part's content.
    /// Otherwise `None`.
    pub value: Option<Range<usize>>,
}

impl FieldSpan {
    /// A span without a `value` range.
    pub fn new(source: SpanSource, raw: Range<usize>) -> Self {
        FieldSpan {
            source,
            raw,
            value: None,
        }
    }
}

/// The normalised view of a request: its fields in request order (spec 3.2).
///
/// Built by [`Transaction::parsed`](crate::Transaction::parsed) and shared by
/// all engines. `Debug` prints fields as [`Field`] does, lengths only.
///
/// A view built by the normaliser also knows where each field's raw bytes are
/// in the request ([`span`](Self::span)); a view built with
/// [`new`](Self::new) has no spans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalisedView {
    fields: Vec<Field>,
    /// Empty, or one span per field.
    spans: Vec<FieldSpan>,
    partial_parse: bool,
}

impl NormalisedView {
    /// A view of `fields`, without spans. `partial_parse` is set when a limit
    /// was hit or the input was ambiguous (spec 3.2, 12.1).
    pub fn new(fields: Vec<Field>, partial_parse: bool) -> Self {
        NormalisedView {
            fields,
            spans: Vec::new(),
            partial_parse,
        }
    }

    /// A view with one span per field, as the normaliser builds it.
    pub(crate) fn with_spans(
        fields: Vec<Field>,
        spans: Vec<FieldSpan>,
        partial_parse: bool,
    ) -> Self {
        debug_assert_eq!(fields.len(), spans.len());
        NormalisedView {
            fields,
            spans,
            partial_parse,
        }
    }

    /// The raw span of field `i` (contract C5 "Raw spans"). `None` when `i`
    /// is out of range or the view was built with [`new`](Self::new), not
    /// by the normaliser.
    pub fn span(&self, i: usize) -> Option<FieldSpan> {
        self.spans.get(i).cloned()
    }

    /// Every field's span, in field order; empty for a view built with
    /// [`new`](Self::new).
    pub(crate) fn spans(&self) -> &[FieldSpan] {
        &self.spans
    }

    /// The fields, in request order.
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// Whether the normaliser hit a limit or found ambiguous input. Engines
    /// may treat it as a signal; events record it as the `partial_parse`
    /// flag.
    pub fn partial_parse(&self) -> bool {
        self.partial_parse
    }
}

/// Builds the view of a request. `headers_view` is the view built before the
/// body arrived, if any; the result starts with its fields.
pub(crate) fn build(
    request: &Request,
    body: &Bytes,
    body_state: BodyState,
    headers_view: Option<&NormalisedView>,
) -> NormalisedView {
    crate::normaliser::build(request, body, body_state, headers_view)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn field(kind: LocationKind, name: &'static [u8]) -> Field {
        Field {
            kind,
            name: Bytes::from_static(name),
            raw: Bytes::from_static(b"1%27"),
            decoded: Bytes::from_static(b"1'"),
        }
    }

    #[test]
    fn location_kind_names_match_serde() {
        for k in LocationKind::ALL {
            let json = serde_json::to_string(&k).unwrap();
            assert_eq!(json, format!("\"{}\"", k.as_str()));
            assert_eq!(k.to_string(), k.as_str());
            assert_eq!(serde_json::from_str::<LocationKind>(&json).unwrap(), k);
        }
        assert!(serde_json::from_str::<LocationKind>("\"Query\"").is_err());
    }

    #[test]
    fn location_kind_ids_are_fixed() {
        for (i, k) in LocationKind::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(k.as_u8()), i);
            assert_eq!(LocationKind::from_u8(k.as_u8()), Some(k));
        }
        assert_eq!(LocationKind::Header.as_u8(), 3);
        assert_eq!(LocationKind::BodyRaw.as_u8(), 10);
        assert_eq!(LocationKind::from_u8(11), Some(LocationKind::CookieName));
        assert_eq!(LocationKind::MultipartFilename.as_u8(), 13);
        assert_eq!(LocationKind::from_u8(14), None);
        assert_eq!(LocationKind::from_u8(255), None);
    }

    #[test]
    fn field_ref_matches_kind_and_exact_name() {
        let f = field(LocationKind::Query, b"id");
        let r = f.field_ref();
        assert_eq!(r, FieldRef::new(LocationKind::Query, &b"id"[..]).unwrap());
        assert!(r.matches(&f));
        assert!(
            !FieldRef::new(LocationKind::Query, &b"ID"[..])
                .unwrap()
                .matches(&f)
        );
        assert!(
            !FieldRef::new(LocationKind::Form, &b"id"[..])
                .unwrap()
                .matches(&f)
        );
        let cookie = field(LocationKind::Cookie, b"Session");
        assert!(
            !FieldRef::new(LocationKind::Cookie, "session")
                .unwrap()
                .matches(&cookie)
        );
    }

    #[test]
    fn header_names_match_without_case() {
        let h2 = field(LocationKind::Header, b"user-agent");
        let r = FieldRef::new(LocationKind::Header, "User-Agent").unwrap();
        assert!(r.matches(&h2));
        assert_eq!(r, h2.field_ref());
        assert!(
            !FieldRef::new(LocationKind::Header, "User-Agents")
                .unwrap()
                .matches(&h2)
        );
        assert!(LocationKind::Header.case_insensitive_names());
        assert!(!LocationKind::Cookie.case_insensitive_names());

        let set: HashSet<FieldRef> = [
            FieldRef::new(LocationKind::Header, "X-Token").unwrap(),
            FieldRef::new(LocationKind::Header, "x-token").unwrap(),
            FieldRef::new(LocationKind::Query, "a").unwrap(),
            FieldRef::new(LocationKind::Query, "A").unwrap(),
        ]
        .into_iter()
        .collect();
        assert_eq!(set.len(), 3, "headers deduplicate, query names do not");
    }

    #[test]
    fn field_ref_json_shape() {
        let r = FieldRef::new(LocationKind::JsonName, "user.name").unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, r#"{"kind":"json_name","name":"user.name"}"#);
        assert_eq!(serde_json::from_str::<FieldRef>(&json).unwrap(), r);
        let path = FieldRef::new(LocationKind::Path, "").unwrap();
        assert_eq!(
            serde_json::to_string(&path).unwrap(),
            r#"{"kind":"path","name":""}"#
        );
    }

    #[test]
    fn field_ref_invalid_utf8_name_uses_base64() {
        let r = FieldRef::new(LocationKind::Cookie, &b"a\xffb"[..]).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, r#"{"kind":"cookie","name_base64":"Yf9i"}"#);
        let back: FieldRef = serde_json::from_str(&json).unwrap();
        assert_eq!(&back.name[..], b"a\xffb");
    }

    #[test]
    fn field_ref_needs_exactly_one_name() {
        for bad in [
            r#"{"kind":"query"}"#,
            r#"{"kind":"query","name":"a","name_base64":"YQ=="}"#,
            r#"{"kind":"query","name_base64":"not base64"}"#,
        ] {
            assert!(serde_json::from_str::<FieldRef>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn field_names_are_capped() {
        let max = vec![b'a'; FieldRef::MAX_NAME_BYTES];
        let r = FieldRef::new(LocationKind::Json, max.clone()).unwrap();
        assert_eq!(r.kind(), LocationKind::Json);
        assert_eq!(r.name().len(), 1024);
        let mut long = max.clone();
        long.push(b'a');
        let err = FieldRef::new(LocationKind::Json, long.clone()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid field reference: name is 1025 bytes, at most 1024 allowed"
        );
        let json = format!(r#"{{"kind":"json","name":"{}"}}"#, "a".repeat(1025));
        assert!(serde_json::from_str::<FieldRef>(&json).is_err());

        let f = Field {
            kind: LocationKind::Json,
            name: Bytes::from(long),
            raw: Bytes::new(),
            decoded: Bytes::new(),
        };
        assert_eq!(f.field_ref().name().len(), 1024, "cut, not rejected");

        // 1023 ASCII bytes, then a two-byte character across the limit.
        let mut text = "a".repeat(1023);
        text.push('é');
        assert_eq!(FieldRef::truncated_name_len(text.as_bytes()), 1023);
        let mut binary = vec![b'a'; 1023];
        binary.extend_from_slice(b"\xc3\xa9\xff");
        assert_eq!(FieldRef::truncated_name_len(&binary), 1024);
        assert_eq!(FieldRef::truncated_name_len(b"short"), 5);
    }

    #[test]
    fn debug_never_prints_values() {
        let f = Field {
            kind: LocationKind::Cookie,
            name: Bytes::from_static(b"session"),
            raw: Bytes::from_static(b"s3cr3t-raw"),
            decoded: Bytes::from_static(b"s3cr3t"),
        };
        let r = format!("{:?}", f.field_ref());
        assert_eq!(r, "FieldRef { kind: Cookie, name: <7 bytes> }");
        let view = NormalisedView::new(vec![f], false);
        let s = format!("{view:?}");
        assert!(!s.contains("s3cr3t"), "{s}");
        assert!(!s.contains("session"), "{s}");
        assert!(s.contains("<7 bytes>") && s.contains("<10 bytes>") && s.contains("<6 bytes>"));
    }

    #[test]
    fn view_accessors() {
        let empty = NormalisedView::default();
        assert!(empty.fields().is_empty());
        assert!(!empty.partial_parse());

        let f = field(LocationKind::Path, b"");
        let view = NormalisedView::new(vec![f.clone()], true);
        assert_eq!(view.fields(), [f]);
        assert!(view.partial_parse());
        assert_eq!(view.span(0), None, "a hand-built view has no spans");
    }

    #[test]
    fn normaliser_version() {
        assert_eq!(NORMALISER_VERSION, 3);
    }
}
