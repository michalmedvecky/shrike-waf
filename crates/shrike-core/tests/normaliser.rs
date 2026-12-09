//! Runs every normaliser golden vector in `testdata/normaliser/` (spec 3.2,
//! contract C5). The file format is described in
//! `testdata/normaliser/README.md`. The Python bindings run the same vectors
//! (`bindings/python/tests/test_golden.py`), so both give the same output.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use shrike_core::normaliser::{self, MAX_FIELDS, decode};
use shrike_core::{
    BodyState, Bytes, Client, FieldSpan, Header, HttpVersion, LocationKind, NORMALISER_VERSION,
    NormalisedView, Request, SpanSource, Transaction, TransactionId,
};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/normaliser/vectors")
}

fn cases() -> Vec<(String, Value)> {
    let mut out: Vec<_> = fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            let stem = p.file_stem().unwrap().to_str().unwrap().to_owned();
            assert_eq!(v["name"], stem.as_str(), "name must match the file name");
            assert!(v["description"].is_string(), "{stem}: description");
            (stem, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(out.len() >= 50, "vectors missing");
    out
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A byte value: a text string, `{"hex": ...}` or
/// `{"repeat": "<text>", "count": n}`.
fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) if o.contains_key("hex") => unhex(o["hex"].as_str().unwrap()),
        Value::Object(o) => o["repeat"]
            .as_str()
            .unwrap()
            .as_bytes()
            .repeat(o["count"].as_u64().unwrap() as usize),
        _ => panic!("bad byte value {v}"),
    }
}

fn input(v: &Value) -> (Request, Bytes, BodyState) {
    let r = &v["request"];
    let mut request = Request::new(
        bytes(&r["method"]).into(),
        bytes(&r["target"]).into(),
        HttpVersion::Http11,
    );
    request.headers = r["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| Header {
            name: bytes(&h[0]).into(),
            value: bytes(&h[1]).into(),
        })
        .collect();
    let body = Bytes::from(bytes(&r["body"]));
    request.has_body = !body.is_empty();
    let state = match r["body_state"].as_str().unwrap() {
        "none" => BodyState::None,
        "complete" => BodyState::Complete,
        "truncated" => BodyState::Truncated,
        s => panic!("bad body_state {s}"),
    };
    (request, body, state)
}

type Row = (String, u8, Vec<u8>, Vec<u8>, Vec<u8>);

fn expected(v: &Value) -> Vec<Row> {
    v["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["kind"].as_str().unwrap().to_owned(),
                u8::try_from(f["kind_id"].as_u64().unwrap()).unwrap(),
                bytes(&f["name"]),
                bytes(&f["raw"]),
                bytes(&f["decoded"]),
            )
        })
        .collect()
}

fn actual(view: &shrike_core::NormalisedView) -> Vec<Row> {
    view.fields()
        .iter()
        .map(|f| {
            (
                f.kind.as_str().to_owned(),
                f.kind.as_u8(),
                f.name.to_vec(),
                f.raw.to_vec(),
                f.decoded.to_vec(),
            )
        })
        .collect()
}

/// Shows a row readably when a vector fails.
fn show(rows: &[Row]) -> Vec<String> {
    rows.iter()
        .map(|(k, id, n, r, d)| {
            format!(
                "{k}({id}) name={:?} raw={:?} decoded={:?}",
                String::from_utf8_lossy(n),
                String::from_utf8_lossy(r),
                String::from_utf8_lossy(d)
            )
        })
        .collect()
}

#[test]
fn golden_vectors() {
    for (name, v) in cases() {
        assert_eq!(
            v["normaliser_version"].as_u64().unwrap(),
            u64::from(NORMALISER_VERSION),
            "{name}: regenerate the vectors for this normaliser version"
        );
        let (request, body, state) = input(&v);
        let view = normaliser::normalise(&request, &body, state);
        let (want, got) = (expected(&v), actual(&view));
        assert!(
            want == got,
            "{name}: fields differ\nwant: {:#?}\ngot:  {:#?}",
            show(&want),
            show(&got)
        );
        assert_eq!(
            view.partial_parse(),
            v["partial_parse"].as_bool().unwrap(),
            "{name}: partial_parse"
        );
        assert!(view.fields().len() <= MAX_FIELDS, "{name}");
        for f in view.fields() {
            assert_eq!(decode(f.kind, &f.raw), f.decoded.to_vec(), "{name}: decode");
            assert_eq!(LocationKind::from_u8(f.kind.as_u8()), Some(f.kind));
        }
        check_spans(&name, &v, &request, &body, &view);
    }
}

/// The span of a golden field as a `FieldSpan`.
fn expected_span(v: &Value) -> FieldSpan {
    let range = |r: &Value| {
        let r = r.as_array().unwrap();
        r[0].as_u64().unwrap() as usize..r[1].as_u64().unwrap() as usize
    };
    let source = match v["source"].as_str().unwrap() {
        "target" => SpanSource::Target,
        "body" => SpanSource::Body,
        "header" => SpanSource::Header(v["header"].as_u64().unwrap() as usize),
        s => panic!("bad span source {s}"),
    };
    FieldSpan {
        source,
        raw: range(&v["raw"]),
        value: v.get("value").map(range),
    }
}

/// Spans (C5 "Raw spans"): equal to the vector's, and each one's bytes are
/// the field's raw bytes, except for a header field (the whole value) and the
/// overflow field (from where it starts to the end of its source).
fn check_spans(name: &str, v: &Value, request: &Request, body: &Bytes, view: &NormalisedView) {
    let want: Vec<FieldSpan> = v["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| expected_span(&f["span"]))
        .collect();
    let got: Vec<FieldSpan> = (0..view.fields().len())
        .map(|i| view.span(i).expect("the normaliser builds spans"))
        .collect();
    assert_eq!(want, got, "{name}: spans");
    assert_eq!(view.span(view.fields().len()), None);
    for (f, span) in view.fields().iter().zip(&got) {
        let source: &[u8] = match span.source {
            SpanSource::Target => &request.target,
            SpanSource::Header(i) => &request.headers[i].value,
            SpanSource::Body => body,
        };
        let bytes = &source[span.raw.clone()];
        let overflow = f.kind == LocationKind::BodyRaw && span.raw.end == source.len();
        if overflow {
            // In the headers, the overflow data starts with `name: `.
            let skip = match span.source {
                SpanSource::Header(i) => request.headers[i].name.len() + 2,
                _ => 0,
            };
            assert!(f.raw[skip..].starts_with(bytes), "{name}: overflow span");
        } else {
            assert_eq!(bytes, &f.raw[..], "{name}: span bytes of {:?}", f.kind);
        }
        if let Some(value) = &span.value {
            assert!(value.end <= source.len(), "{name}: value span");
            assert!(
                matches!(
                    f.kind,
                    LocationKind::JsonName | LocationKind::MultipartFilename
                ),
                "{name}: value span on {:?}",
                f.kind
            );
        }
    }
}

/// The view a transaction builds in two steps (headers, then body) equals the
/// one built in one go.
#[test]
fn golden_vectors_through_transactions() {
    for (name, v) in cases() {
        let (request, body, state) = input(&v);
        let direct = normaliser::normalise(&request, &body, state);
        let mut tx = Transaction::new(
            TransactionId::from_bytes([7; 16]),
            Arc::from("default"),
            Client {
                peer: None,
                address: None,
            },
            request,
        );
        let headers = tx.parsed().clone();
        assert_eq!(
            headers.fields(),
            &direct.fields()[..headers.fields().len()],
            "{name}: headers view is a prefix"
        );
        tx.set_body(body, state);
        assert_eq!(tx.parsed(), &direct, "{name}: two-step view");
    }
}
