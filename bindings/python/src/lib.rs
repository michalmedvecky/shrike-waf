//! Python bindings for the normaliser (spec 10.1, contract C5).
//!
//! The Python module `shrike_core` exposes the Rust normaliser of
//! `shrike-core` unchanged, so the training pipeline extracts exactly the
//! fields the daemon inspects. Its interface is documented in
//! `dev-docs/contracts/normaliser.md`; `tests/test_golden.py` checks it
//! against every golden vector in `testdata/normaliser/`.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use shrike_core::normaliser::{self, MAX_FIELDS, MAX_JSON_DEPTH};
use shrike_core::{
    BodyState, Bytes, Header, HttpVersion, LocationKind, NORMALISER_VERSION, Request,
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
    let view = py.detach(|| normaliser::normalise(&request, &body, state));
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

/// The Python module `shrike_core`.
#[pymodule(name = "shrike_core")]
fn shrike_core_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalise, m)?)?;
    m.add_function(wrap_pyfunction!(decode, m)?)?;
    m.add("NORMALISER_VERSION", NORMALISER_VERSION)?;
    m.add("MAX_FIELDS", MAX_FIELDS)?;
    m.add("MAX_JSON_DEPTH", MAX_JSON_DEPTH)?;
    let kinds: Vec<&str> = LocationKind::ALL.iter().map(|k| k.as_str()).collect();
    m.add("LOCATION_KINDS", PyTuple::new(m.py(), kinds)?)?;
    Ok(())
}
