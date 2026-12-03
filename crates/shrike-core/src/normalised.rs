//! The normalised view: the flat list of fields engines inspect (spec 3.2).
//!
//! This module defines the types only. The normaliser that fills them is work
//! package W3; until it lands, every view is empty.

use std::fmt;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::transaction::{BodyState, Request};

/// The version of the normaliser's output.
///
/// Raised on any change to the fields the normaliser produces. Model bundles
/// record the version they were trained with, and an engine refuses a bundle
/// whose version differs (spec 9.3). 0 means "no normaliser yet": the views
/// are empty.
pub const NORMALISER_VERSION: u32 = 0;

/// Where in the request a field comes from (spec 3.2).
///
/// Serialized as its lowercase name, such as `"query_name"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationKind {
    /// The request path, as one field with an empty name.
    Path,
    /// A query parameter value, named by the parameter name.
    Query,
    /// A query parameter name, as a field of its own.
    QueryName,
    /// A header value, named by the header name; transport headers such as
    /// `Host` and `Content-Length` are skipped.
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
    /// A text part of a `multipart/form-data` body, or a file part's
    /// filename. File contents are not inspected in the MVP.
    Multipart,
    /// The body as one field with an empty name, when its content type is
    /// none of the above, or the rest of the request once a limit was hit.
    BodyRaw,
}

impl LocationKind {
    /// Every location kind, in the order of the spec's table.
    pub const ALL: [LocationKind; 11] = [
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
/// Unicode-normalises and keeps invalid UTF-8 as it is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Field {
    /// Where the field comes from.
    pub kind: LocationKind,
    /// The field's name, decoded like its value. Empty for `path` and
    /// `body_raw`.
    pub name: Bytes,
    /// The value as it appeared in the request.
    pub raw: Bytes,
    /// The value after decoding (spec 3.2). Engines inspect this, and finding
    /// ranges are offsets into it.
    pub decoded: Bytes,
}

impl Field {
    /// The reference that identifies this field.
    pub fn field_ref(&self) -> FieldRef {
        FieldRef {
            kind: self.kind,
            name: self.name.clone(),
        }
    }
}

/// Identifies a field by location kind and name, in exceptions
/// (`exclude_field`) and findings.
///
/// Serialized as `{"kind":"query","name":"id"}`. The name is a byte string
/// and serializes as a JSON string with invalid UTF-8 replaced by U+FFFD, so
/// a name that is not UTF-8 does not survive a round trip unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldRef {
    /// The location kind.
    pub kind: LocationKind,
    /// The field name; empty for `path` and `body_raw`.
    #[serde(with = "crate::lossy")]
    pub name: Bytes,
}

impl FieldRef {
    /// A reference to the field of `kind` named `name`.
    pub fn new(kind: LocationKind, name: impl Into<Bytes>) -> Self {
        FieldRef {
            kind,
            name: name.into(),
        }
    }

    /// Whether `field` is the field this reference names: same kind, and
    /// byte-for-byte the same name.
    pub fn matches(&self, field: &Field) -> bool {
        self.kind == field.kind && self.name == field.name
    }
}

/// The normalised view of a request: its fields in request order (spec 3.2).
///
/// Built at most once per request content by
/// [`Transaction::parsed`](crate::Transaction::parsed) and shared by all
/// engines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalisedView {
    fields: Vec<Field>,
    partial_parse: bool,
}

impl NormalisedView {
    /// A view of `fields`. `partial_parse` is set when a limit was hit or the
    /// input was ambiguous (spec 3.2, 12.1).
    pub fn new(fields: Vec<Field>, partial_parse: bool) -> Self {
        NormalisedView {
            fields,
            partial_parse,
        }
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

/// Builds the view of a request. Placeholder until work package W3: returns
/// an empty view and does no normalisation.
pub(crate) fn build(_request: &Request, _body: &Bytes, _body_state: BodyState) -> NormalisedView {
    NormalisedView::default()
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn field_ref_matches_kind_and_exact_name() {
        let field = Field {
            kind: LocationKind::Query,
            name: Bytes::from_static(b"id"),
            raw: Bytes::from_static(b"1%27"),
            decoded: Bytes::from_static(b"1'"),
        };
        let r = field.field_ref();
        assert_eq!(r, FieldRef::new(LocationKind::Query, &b"id"[..]));
        assert!(r.matches(&field));
        assert!(!FieldRef::new(LocationKind::Query, &b"ID"[..]).matches(&field));
        assert!(!FieldRef::new(LocationKind::Form, &b"id"[..]).matches(&field));
    }

    #[test]
    fn field_ref_json_shape() {
        let r = FieldRef::new(LocationKind::JsonName, "user.name");
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, r#"{"kind":"json_name","name":"user.name"}"#);
        assert_eq!(serde_json::from_str::<FieldRef>(&json).unwrap(), r);
    }

    #[test]
    fn field_ref_invalid_utf8_name_is_replaced() {
        let r = FieldRef::new(LocationKind::Cookie, &b"a\xffb"[..]);
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, "{\"kind\":\"cookie\",\"name\":\"a\u{fffd}b\"}");
        let back: FieldRef = serde_json::from_str(&json).unwrap();
        assert_eq!(&back.name[..], "a\u{fffd}b".as_bytes());
    }

    #[test]
    fn view_accessors() {
        let empty = NormalisedView::default();
        assert!(empty.fields().is_empty());
        assert!(!empty.partial_parse());

        let f = Field {
            kind: LocationKind::Path,
            name: Bytes::new(),
            raw: Bytes::from_static(b"/a"),
            decoded: Bytes::from_static(b"/a"),
        };
        let view = NormalisedView::new(vec![f.clone()], true);
        assert_eq!(view.fields(), [f]);
        assert!(view.partial_parse());
    }

    #[test]
    fn no_normaliser_yet() {
        assert_eq!(NORMALISER_VERSION, 0);
    }
}
