//! Python bindings for the normaliser, the prefilter and the windowing
//! (spec 10.1, contracts C5 and C6).
//!
//! The Python module `shrike_core` exposes the Rust functions of
//! `shrike-core` unchanged, so the training pipeline extracts exactly the
//! fields the daemon inspects and cuts them into exactly the model inputs
//! the ML engine scores. Its interface is documented in
//! `dev-docs/contracts/normaliser.md`; `tests/test_golden.py` and
//! `tests/test_windowing.py` check it against every golden vector in
//! `testdata/normaliser/` and `testdata/windowing/`.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use shrike_core::normaliser::{self, MAX_FIELDS, MAX_JSON_DEPTH};
use shrike_core::prefilter::Prefilter;
use shrike_core::window::{
    self, BUNDLE_FORMATS, LOCATION_CLASS_BASE, LOCATION_CLASS_COUNT, MAX_WINDOWS_PER_FIELD,
    NAME_SLOT, NameSlot, PADDING_TOKEN, SEPARATOR_TOKEN, SEQUENCE_LENGTH, SEQUENCE_LENGTH_V2,
    VOCABULARY_SIZE, VOCABULARY_SIZE_V2, WINDOW_BYTES, WINDOW_HEAD, WINDOW_STRIDE, WINDOW_TAIL,
};
use shrike_core::{
    BodyState, Bytes, Header, HttpVersion, LocationKind, NORMALISER_VERSION, NormalisedView,
    PREFILTER_VERSION, Request, SpanSource,
};

fn kind_by_name(name: &str) -> PyResult<LocationKind> {
    LocationKind::ALL
        .into_iter()
        .find(|k| k.as_str() == name)
        .ok_or_else(|| PyValueError::new_err(format!("unknown location kind {name:?}")))
}

fn body_state(name: &str) -> PyResult<BodyState> {
    match name {
        "none" => Ok(BodyState::None),
        "complete" => Ok(BodyState::Complete),
        "truncated" => Ok(BodyState::Truncated),
        _ => Err(PyValueError::new_err(format!(
            "unknown body_state {name:?}: expected none, complete or truncated"
        ))),
    }
}

/// The normaliser's view of one request, from the arguments `normalise`
/// and `spans` share.
fn normalise_view(
    py: Python<'_>,
    method: &[u8],
    target: &[u8],
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<&[u8]>,
    body_state: &str,
) -> PyResult<NormalisedView> {
    let state = self::body_state(body_state)?;
    let mut request = Request::new(
        Bytes::copy_from_slice(method),
        Bytes::copy_from_slice(target),
        HttpVersion::Http11,
    );
    request.headers = headers
        .into_iter()
        .map(|(name, value)| Header {
            name: name.into(),
            value: value.into(),
        })
        .collect();
    let body = Bytes::copy_from_slice(body.unwrap_or_default());
    request.has_body = !body.is_empty();
    Ok(py.detach(|| normaliser::normalise(&request, &body, state)))
}

/// One field's span: `(source, header_index, raw_start, raw_end,
/// value_start, value_end)`.
type PySpan = (
    &'static str,
    Option<usize>,
    usize,
    usize,
    Option<usize>,
    Option<usize>,
);

/// spans(method, target, headers, body=b"", body_state="none")
/// --
///
/// Where each field's raw bytes are in the request (contract C5 "Raw
/// spans"), for the same arguments as `normalise`: one tuple per field, in
/// the order of `normalise`'s fields,
/// `(source, header_index, raw_start, raw_end, value_start, value_end)`.
///
/// `source` is `"target"`, `"header"` or `"body"`; `header_index` is the
/// header's index in `headers` (skipped headers counted) for a header, else
/// `None`. `raw_start:raw_end` is the half-open byte range of the field's
/// raw bytes in that source (the target, the header's value, the body as
/// given). `value_start:value_end` is set only for `json_name` (the key's
/// whole value as written) and `multipart_filename` (the part's content),
/// else both are `None`.
#[pyfunction]
#[pyo3(signature = (method, target, headers, body = None, body_state = "none"))]
fn spans(
    py: Python<'_>,
    method: &[u8],
    target: &[u8],
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<&[u8]>,
    body_state: &str,
) -> PyResult<Vec<PySpan>> {
    let view = normalise_view(py, method, target, headers, body, body_state)?;
    (0..view.fields().len())
        .map(|i| {
            let s = view
                .span(i)
                .ok_or_else(|| PyValueError::new_err(format!("field {i} has no span")))?;
            let (source, header) = match s.source {
                SpanSource::Target => ("target", None),
                SpanSource::Header(h) => ("header", Some(h)),
                SpanSource::Body => ("body", None),
            };
            Ok((
                source,
                header,
                s.raw.start,
                s.raw.end,
                s.value.as_ref().map(|v| v.start),
                s.value.as_ref().map(|v| v.end),
            ))
        })
        .collect()
}

/// One field: `(kind, name, raw, decoded)`.
type PyField<'py> = (
    &'static str,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
);

/// normalise(method, target, headers, body=b"", body_state="none")
/// --
///
/// Normalises one request (spec 3.2) and returns `(fields, partial_parse)`.
///
/// `method` and `target` are bytes; `headers` is a sequence of
/// `(name, value)` bytes pairs in received order; `body` is bytes and is
/// used only when `body_state` is `"complete"` or `"truncated"`.
///
/// `fields` is a list of `(kind, name, raw, decoded)` tuples in request
/// order: `kind` is a location kind name from `LOCATION_KINDS`, the others
/// are bytes. `partial_parse` is a bool.
#[pyfunction]
#[pyo3(signature = (method, target, headers, body = None, body_state = "none"))]
fn normalise<'py>(
    py: Python<'py>,
    method: &[u8],
    target: &[u8],
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<&[u8]>,
    body_state: &str,
) -> PyResult<(Vec<PyField<'py>>, bool)> {
    let view = normalise_view(py, method, target, headers, body, body_state)?;
    let fields = view
        .fields()
        .iter()
        .map(|f| {
            (
                f.kind.as_str(),
                PyBytes::new(py, &f.name),
                PyBytes::new(py, &f.raw),
                PyBytes::new(py, &f.decoded),
            )
        })
        .collect();
    Ok((fields, view.partial_parse()))
}

/// decode(kind, value)
/// --
///
/// Decodes `value` (bytes) the way the normaliser decodes a field of `kind`
/// (a name from `LOCATION_KINDS`) from its raw bytes, and returns bytes. For
/// every field the normaliser returns, `decode(kind, raw) == decoded`.
#[pyfunction]
fn decode<'py>(py: Python<'py>, kind: &str, value: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let kind = kind_by_name(kind)?;
    let out = py.detach(|| normaliser::decode(kind, value));
    Ok(PyBytes::new(py, &out))
}

fn prefilter_by_version(version: u32) -> PyResult<Prefilter> {
    Prefilter::from_version(version).ok_or_else(|| {
        PyValueError::new_err(format!(
            "prefilter version {version} is not supported: expected one of PREFILTER_VERSIONS"
        ))
    })
}

/// prefilter_clears(kind, value, prefilter_version=PREFILTER_VERSION)
/// --
///
/// Whether the prefilter clears a field of `kind` (a name from
/// `LOCATION_KINDS`) whose decoded value is `value` (bytes), so that it is
/// not scored (spec 9.1 step 2, contract C6 "Prefilter version").
/// `prefilter_version` is one of `PREFILTER_VERSIONS`: version 1 does not
/// look at the kind; version 2 also clears a `path` of plain segments.
#[pyfunction]
#[pyo3(signature = (kind, value, prefilter_version = PREFILTER_VERSION))]
fn prefilter_clears(kind: &str, value: &[u8], prefilter_version: u32) -> PyResult<bool> {
    let kind = kind_by_name(kind)?;
    Ok(prefilter_by_version(prefilter_version)?.clears(kind, value))
}

/// tokens(kind, value, prefilter_version=PREFILTER_VERSION, *, name=b"", format=1)
/// --
///
/// The model inputs of one field of `kind` (a name from `LOCATION_KINDS`)
/// with the decoded value `value` (bytes), exactly as the ML engine builds
/// them with a bundle of `prefilter_version` (one of `PREFILTER_VERSIONS`)
/// and bundle `format` (one of `BUNDLE_FORMATS`): an empty list when the
/// prefilter clears the value, else one list of token ids per window the
/// model scores (at most `MAX_WINDOWS_PER_FIELD`: the first `WINDOW_HEAD`
/// and the last `WINDOW_TAIL` of a longer value, spec 9.1 step 4, contract
/// C6).
///
/// Format 1: `SEQUENCE_LENGTH` ids, the location class token, the window's
/// bytes, then `PADDING_TOKEN`; `name` must be empty (format 1 has no name).
/// Format 2 (field-aware input, dev-docs/ml/field-aware-input.md; only if
/// arm N1 passes): `SEQUENCE_LENGTH_V2` ids, the class token, the name slot
/// of the field's C5 `name` (see `name_slot`, left-padded to `NAME_SLOT`),
/// `SEPARATOR_TOKEN`, then the window's bytes and padding.
#[pyfunction]
#[pyo3(signature = (kind, value, prefilter_version = PREFILTER_VERSION, *, name = b"".as_slice(), format = 1))]
fn tokens(
    kind: &str,
    value: &[u8],
    prefilter_version: u32,
    name: &[u8],
    format: u32,
) -> PyResult<Vec<Vec<u16>>> {
    let kind = kind_by_name(kind)?;
    let prefilter = prefilter_by_version(prefilter_version)?;
    let slot = match format {
        1 if name.is_empty() => None,
        1 => {
            return Err(PyValueError::new_err(
                "format 1 has no name: pass name only with format=2",
            ));
        }
        2 => Some(NameSlot::new(kind, name)),
        _ => {
            return Err(PyValueError::new_err(format!(
                "bundle format {format} is not supported: expected one of BUNDLE_FORMATS"
            )));
        }
    };
    if prefilter.clears(kind, value) {
        return Ok(Vec::new());
    }
    Ok(window::windows(value)
        .map(|w| match &slot {
            None => w.tokens(kind).to_vec(),
            Some(slot) => w.tokens_v2(kind, slot).to_vec(),
        })
        .collect())
}

/// name_slot(kind, name)
/// --
///
/// The bytes of the format-2 name slot of a field of `kind` (a name from
/// `LOCATION_KINDS`) whose C5 name is `name` (bytes): at most `NAME_SLOT`
/// bytes, the name's last ones; ASCII-lowercased for `header`; empty for
/// `path`, `body_raw` and the name kinds. The same function the engine
/// runs (`NameSlot` in `shrike-core`); for tests and diagnostics.
#[pyfunction]
fn name_slot<'py>(py: Python<'py>, kind: &str, name: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let kind = kind_by_name(kind)?;
    Ok(PyBytes::new(py, NameSlot::new(kind, name).as_bytes()))
}

/// The Python module `shrike_core`.
#[pymodule(name = "shrike_core")]
fn shrike_core_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalise, m)?)?;
    m.add_function(wrap_pyfunction!(decode, m)?)?;
    m.add_function(wrap_pyfunction!(spans, m)?)?;
    m.add_function(wrap_pyfunction!(prefilter_clears, m)?)?;
    m.add_function(wrap_pyfunction!(tokens, m)?)?;
    m.add_function(wrap_pyfunction!(name_slot, m)?)?;
    m.add("NORMALISER_VERSION", NORMALISER_VERSION)?;
    m.add("PREFILTER_VERSION", PREFILTER_VERSION)?;
    let versions: Vec<u32> = Prefilter::ALL.iter().map(|p| p.version()).collect();
    m.add("PREFILTER_VERSIONS", PyTuple::new(m.py(), versions)?)?;
    m.add("WINDOW_BYTES", WINDOW_BYTES)?;
    m.add("WINDOW_STRIDE", WINDOW_STRIDE)?;
    m.add("MAX_WINDOWS_PER_FIELD", MAX_WINDOWS_PER_FIELD)?;
    m.add("WINDOW_HEAD", WINDOW_HEAD)?;
    m.add("WINDOW_TAIL", WINDOW_TAIL)?;
    m.add("SEQUENCE_LENGTH", SEQUENCE_LENGTH)?;
    m.add("VOCABULARY_SIZE", VOCABULARY_SIZE)?;
    m.add("LOCATION_CLASS_BASE", LOCATION_CLASS_BASE)?;
    m.add("LOCATION_CLASS_COUNT", LOCATION_CLASS_COUNT)?;
    m.add("PADDING_TOKEN", PADDING_TOKEN)?;
    m.add("BUNDLE_FORMATS", PyTuple::new(m.py(), BUNDLE_FORMATS)?)?;
    m.add("NAME_SLOT", NAME_SLOT)?;
    m.add("SEPARATOR_TOKEN", SEPARATOR_TOKEN)?;
    m.add("SEQUENCE_LENGTH_V2", SEQUENCE_LENGTH_V2)?;
    m.add("VOCABULARY_SIZE_V2", VOCABULARY_SIZE_V2)?;
    m.add("MAX_FIELDS", MAX_FIELDS)?;
    m.add("MAX_JSON_DEPTH", MAX_JSON_DEPTH)?;
    let kinds: Vec<&str> = LocationKind::ALL.iter().map(|k| k.as_str()).collect();
    m.add("LOCATION_KINDS", PyTuple::new(m.py(), kinds)?)?;
    Ok(())
}
