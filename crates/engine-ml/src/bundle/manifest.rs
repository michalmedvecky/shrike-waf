//! `manifest.json` (contract C6, "Manifest"): load checks 5 to 12.
//!
//! Check 5 is equivalent to `manifest.schema.json` except for its `const`
//! values (format, window, token layout and kind map, class list), which
//! checks 6, 9, 10 and 11 compare with their own error codes; together the
//! checks accept exactly what the schema accepts, plus the rules it cannot
//! express (duplicate keys, threshold order, the kind map against the
//! engine's kinds).
//!
//! Format 2 (the field-aware input, `dev-docs/ml/field-aware-input.md`;
//! in C6 only if arm N1 passes) adds `tokens.separator` and
//! `tokens.name_slot`: check 5 requires both in format 2 and refuses them
//! in any other format (the schema's `if`/`then`), and check 10 compares
//! the token layout of the bundle's format.

use serde_json::{Map, Value};
use shrike_core::window::{
    LOCATION_CLASS_BASE, LOCATION_CLASS_COUNT, MAX_WINDOWS_PER_FIELD, NAME_SLOT, PADDING_TOKEN,
    SEPARATOR_TOKEN, SEQUENCE_LENGTH, SEQUENCE_LENGTH_V2, VOCABULARY_SIZE, VOCABULARY_SIZE_V2,
    WINDOW_BYTES, WINDOW_HEAD, WINDOW_STRIDE, WINDOW_TAIL,
};
use shrike_core::{LocationKind, NORMALISER_VERSION, Prefilter};

use super::{BundleError, Code, json};

/// The bundle formats this engine supports (`shrike_core`'s
/// `BUNDLE_FORMATS`).
pub const SUPPORTED_FORMATS: [u64; 2] = [1, 2];

/// A bundle format: what the model's input is (C6 B4, B7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// The class token, the value bytes and padding: 257 tokens. Every
    /// released bundle.
    V1,
    /// The class token, the field's name slot, the separator, the value
    /// bytes and padding: 290 tokens (`dev-docs/ml/field-aware-input.md`).
    V2,
}

impl Format {
    /// The manifest's `format` value.
    pub const fn number(self) -> u32 {
        match self {
            Format::V1 => 1,
            Format::V2 => 2,
        }
    }

    /// Tokens per window: the model input's second dimension.
    pub const fn sequence_length(self) -> usize {
        match self {
            Format::V1 => SEQUENCE_LENGTH,
            Format::V2 => SEQUENCE_LENGTH_V2,
        }
    }
}

/// The output classes, in output order (spec 9.2).
pub const CLASSES: [&str; 8] = [
    "benign",
    "sqli",
    "xss",
    "cmdi",
    "traversal",
    "ssti",
    "xxe",
    "other_attack",
];

/// One sensitivity's thresholds (spec 9.4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThresholdPair {
    /// A field at or above this score is a finding.
    pub detect: f64,
    /// A request at or above this score is blocked (in block mode).
    pub block: f64,
}

/// The calibrated thresholds of a bundle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    /// `low` sensitivity.
    pub low: ThresholdPair,
    /// `medium` sensitivity (the default).
    pub medium: ThresholdPair,
    /// `high` sensitivity.
    pub high: ThresholdPair,
}

/// What the engine keeps of a manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    /// The model's name (a label of `shrike_ml_model_info`).
    pub name: String,
    /// The model's version (a label of `shrike_ml_model_info`).
    pub version: String,
    /// `public` or `private`.
    pub line: String,
    /// The calibrated thresholds.
    pub thresholds: Thresholds,
    /// `evaluation.gates_passed` (a label of `shrike_ml_model_info`).
    pub gates_passed: bool,
    /// The prefilter version the training data was prefiltered with
    /// (`prefilter_version`); the engine applies the same one (C6).
    pub prefilter: Prefilter,
    /// The bundle format: the model's input.
    pub format: Format,
}

type R<T> = Result<T, String>;

fn at(path: &str, message: impl std::fmt::Display) -> String {
    if path.is_empty() {
        format!("the manifest {message}")
    } else {
        format!("{path}: {message}")
    }
}

fn object<'a>(v: &'a Value, path: &str) -> R<&'a Map<String, Value>> {
    v.as_object().ok_or_else(|| at(path, "must be an object"))
}

/// Required keys must be present; with `closed`, no other key is allowed.
fn keys(m: &Map<String, Value>, path: &str, required: &[&str], closed: bool) -> R<()> {
    for k in required {
        if !m.contains_key(*k) {
            let where_ = if path.is_empty() { "/" } else { path };
            return Err(format!("{where_}: required key {k:?} is missing"));
        }
    }
    if closed && let Some(k) = m.keys().find(|k| !required.contains(&k.as_str())) {
        return Err(at(
            &format!("{path}/{}", k.chars().take(64).collect::<String>()),
            "unknown key",
        ));
    }
    Ok(())
}

/// A JSON Schema integer: a number with no fractional part.
fn integer(v: &Value, path: &str) -> R<i128> {
    if let Some(n) = v.as_i64() {
        return Ok(i128::from(n));
    }
    if let Some(n) = v.as_u64() {
        return Ok(i128::from(n));
    }
    match v.as_f64() {
        Some(f) if f.fract() == 0.0 && f.abs() < 1e30 => Ok(f as i128),
        _ => Err(at(path, "must be an integer")),
    }
}

fn integer_min(v: &Value, path: &str, min: i128) -> R<i128> {
    let n = integer(v, path)?;
    if n < min {
        return Err(at(path, format_args!("{n} is less than {min}")));
    }
    Ok(n)
}

fn number(v: &Value, path: &str, lo: f64, hi: f64) -> R<f64> {
    let x = v.as_f64().ok_or_else(|| at(path, "must be a number"))?;
    if x < lo {
        return Err(at(path, format_args!("{x} is less than {lo}")));
    }
    if x > hi {
        return Err(at(path, format_args!("{x} is greater than {hi}")));
    }
    Ok(x)
}

fn string<'a>(v: &'a Value, path: &str) -> R<&'a str> {
    v.as_str().ok_or_else(|| at(path, "must be a string"))
}

fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 9
                && p.bytes().all(|c| c.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn pair(v: &Value, path: &str) -> R<ThresholdPair> {
    let m = object(v, path)?;
    keys(m, path, &["detect", "block"], true)?;
    Ok(ThresholdPair {
        detect: number(&m["detect"], &format!("{path}/detect"), 0.0, 1.0)?,
        block: number(&m["block"], &format!("{path}/block"), 0.0, 1.0)?,
    })
}

const TOP: [&str; 15] = [
    "format",
    "name",
    "version",
    "line",
    "normaliser_version",
    "prefilter_version",
    "window",
    "tokens",
    "classes",
    "thresholds",
    "evaluation",
    "training_data_manifest_sha256",
    "source_commit",
    "parameters",
    "licence",
];

const EVALUATION: [&str; 11] = [
    "benign_requests",
    "attack_requests",
    "false_positive_rate",
    "detection_rate",
    "detection_rate_per_class",
    "evasion_detection_rate",
    "evasion_requests",
    "prefilter_cleared_attack_fields",
    "quantisation_detection_loss",
    "previous",
    "gates_passed",
];

/// Check 5: the schema without its `const` values.
fn shape(v: &Value) -> R<(Thresholds, bool)> {
    let m = object(v, "")?;
    keys(m, "", &TOP, true)?;
    integer(&m["format"], "/format")?;
    if !is_label(string(&m["name"], "/name")?) {
        return Err(at("/name", "must be an RFC 1123 label"));
    }
    if !is_semver(string(&m["version"], "/version")?) {
        return Err(at(
            "/version",
            "must be MAJOR.MINOR.PATCH without leading zeros",
        ));
    }
    match string(&m["line"], "/line")? {
        "public" | "private" => {}
        _ => return Err(at("/line", "must be public or private")),
    }
    integer_min(&m["normaliser_version"], "/normaliser_version", 1)?;
    integer_min(&m["prefilter_version"], "/prefilter_version", 1)?;
    let w = object(&m["window"], "/window")?;
    keys(
        w,
        "/window",
        &["bytes", "stride", "max_per_field", "head", "tail"],
        true,
    )?;
    let t = object(&m["tokens"], "/tokens")?;
    const TOKENS: [&str; 8] = [
        "vocabulary",
        "sequence",
        "location_class_base",
        "location_class_count",
        "padding",
        "location_classes",
        "separator",
        "name_slot",
    ];
    // The schema's `if format = 2`: format 2 requires the separator and the
    // name slot, every other format refuses them.
    let tokens = if equals(&m["format"], 2) {
        &TOKENS[..]
    } else {
        &TOKENS[..6]
    };
    keys(t, "/tokens", tokens, true)?;
    let lc = object(&t["location_classes"], "/tokens/location_classes")?;
    for (name, class) in lc {
        let path = format!(
            "/tokens/location_classes/{}",
            name.chars().take(64).collect::<String>()
        );
        let b = name.as_bytes();
        if b.is_empty()
            || b.len() > 64
            || !b[0].is_ascii_lowercase()
            || !b
                .iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(at(&path, "is not a valid location kind name"));
        }
        let n = integer(class, &path)?;
        if !(0..=15).contains(&n) {
            return Err(at(&path, format_args!("{n} is not a class from 0 to 15")));
        }
    }
    let th = object(&m["thresholds"], "/thresholds")?;
    keys(th, "/thresholds", &["low", "medium", "high"], true)?;
    let thresholds = Thresholds {
        low: pair(&th["low"], "/thresholds/low")?,
        medium: pair(&th["medium"], "/thresholds/medium")?,
        high: pair(&th["high"], "/thresholds/high")?,
    };
    let gates = evaluation(&m["evaluation"])?;
    if !is_hex(
        string(
            &m["training_data_manifest_sha256"],
            "/training_data_manifest_sha256",
        )?,
        64,
    ) {
        return Err(at(
            "/training_data_manifest_sha256",
            "must be 64 lowercase hex digits",
        ));
    }
    if !is_hex(string(&m["source_commit"], "/source_commit")?, 40) {
        return Err(at("/source_commit", "must be 40 lowercase hex digits"));
    }
    integer_min(&m["parameters"], "/parameters", 1)?;
    let licence = string(&m["licence"], "/licence")?.chars().count();
    if !(1..=256).contains(&licence) {
        return Err(at("/licence", "must be 1 to 256 characters"));
    }
    Ok((thresholds, gates))
}

fn evaluation(v: &Value) -> R<bool> {
    let p = "/evaluation";
    let e = object(v, p)?;
    keys(e, p, &EVALUATION, false)?;
    for k in ["benign_requests", "attack_requests", "evasion_requests"] {
        integer_min(&e[k], &format!("{p}/{k}"), 0)?;
    }
    for k in [
        "false_positive_rate",
        "detection_rate",
        "evasion_detection_rate",
        "prefilter_cleared_attack_fields",
    ] {
        number(&e[k], &format!("{p}/{k}"), 0.0, 1.0)?;
    }
    number(
        &e["quantisation_detection_loss"],
        &format!("{p}/quantisation_detection_loss"),
        -1.0,
        1.0,
    )?;
    let per = object(
        &e["detection_rate_per_class"],
        &format!("{p}/detection_rate_per_class"),
    )?;
    for (class, entry) in per {
        let path = format!(
            "{p}/detection_rate_per_class/{}",
            class.chars().take(64).collect::<String>()
        );
        if !CLASSES[1..].contains(&class.as_str()) {
            return Err(at(&path, "is not an attack class"));
        }
        let m = object(entry, &path)?;
        keys(m, &path, &["samples", "rate"], true)?;
        integer_min(&m["samples"], &format!("{path}/samples"), 0)?;
        number(&m["rate"], &format!("{path}/rate"), 0.0, 1.0)?;
    }
    let prev = &e["previous"];
    if !prev.is_null() {
        let path = format!("{p}/previous");
        let m = object(prev, &path).map_err(|_| at(&path, "must be null or an object"))?;
        keys(m, &path, &["version", "detection_rate_delta"], true)?;
        if !is_semver(string(&m["version"], &format!("{path}/version"))?) {
            return Err(at(
                &format!("{path}/version"),
                "must be MAJOR.MINOR.PATCH without leading zeros",
            ));
        }
        number(
            &m["detection_rate_delta"],
            &format!("{path}/detection_rate_delta"),
            -1.0,
            1.0,
        )?;
    }
    e["gates_passed"]
        .as_bool()
        .ok_or_else(|| at(&format!("{p}/gates_passed"), "must be a boolean"))
}

fn equals(v: &Value, want: u64) -> bool {
    v.as_u64() == Some(want) || v.as_f64() == Some(want as f64)
}

/// Checks 5 to 12 of a manifest.
pub fn check(bytes: &[u8]) -> Result<Manifest, BundleError> {
    let manifest_err = |d: String| BundleError::new(Code::Manifest, d);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| manifest_err("manifest.json is not valid UTF-8".into()))?;
    if text.starts_with('\u{feff}') {
        return Err(manifest_err(
            "manifest.json starts with a byte order mark".into(),
        ));
    }
    let v = json::parse(text).map_err(|e| manifest_err(format!("manifest.json: {e}")))?;
    let (thresholds, gates_passed) = shape(&v).map_err(manifest_err)?;
    let m = v
        .as_object()
        .unwrap_or_else(|| unreachable!("checked by shape"));

    // 6.
    let format = &m["format"];
    let format = if equals(format, 1) {
        Format::V1
    } else if equals(format, 2) {
        Format::V2
    } else {
        return Err(BundleError::new(
            Code::Format,
            format!(
                "bundle format {format} is not supported, this engine supports formats {SUPPORTED_FORMATS:?}"
            ),
        ));
    };
    // 7, 8.
    let nv = &m["normaliser_version"];
    if !equals(nv, u64::from(NORMALISER_VERSION)) {
        return Err(BundleError::new(
            Code::NormaliserVersion,
            format!(
                "bundle was trained with normaliser version {nv}, this engine has {NORMALISER_VERSION}"
            ),
        ));
    }
    let pv = &m["prefilter_version"];
    let Some(prefilter) = Prefilter::ALL
        .into_iter()
        .find(|p| equals(pv, u64::from(p.version())))
    else {
        let supported: Vec<u32> = Prefilter::ALL.iter().map(|p| p.version()).collect();
        return Err(BundleError::new(
            Code::PrefilterVersion,
            format!(
                "bundle was trained with prefilter version {pv}, this engine supports versions {supported:?}"
            ),
        ));
    };
    // 9.
    let w = &m["window"];
    for (key, want) in [
        ("bytes", WINDOW_BYTES),
        ("stride", WINDOW_STRIDE),
        ("max_per_field", MAX_WINDOWS_PER_FIELD),
        ("head", WINDOW_HEAD),
        ("tail", WINDOW_TAIL),
    ] {
        if !equals(&w[key], want as u64) {
            return Err(BundleError::new(
                Code::Window,
                format!("window.{key} is {}, this engine supports {want}", w[key]),
            ));
        }
    }
    // 10: the token layout of the bundle's format.
    let t = &m["tokens"];
    let layout: &[(&str, u16)] = match format {
        Format::V1 => &[
            ("vocabulary", VOCABULARY_SIZE),
            ("sequence", SEQUENCE_LENGTH as u16),
            ("location_class_base", LOCATION_CLASS_BASE),
            ("location_class_count", LOCATION_CLASS_COUNT),
            ("padding", PADDING_TOKEN),
        ],
        Format::V2 => &[
            ("vocabulary", VOCABULARY_SIZE_V2),
            ("sequence", SEQUENCE_LENGTH_V2 as u16),
            ("location_class_base", LOCATION_CLASS_BASE),
            ("location_class_count", LOCATION_CLASS_COUNT),
            ("padding", PADDING_TOKEN),
            ("separator", SEPARATOR_TOKEN),
            ("name_slot", NAME_SLOT as u16),
        ],
    };
    for &(key, want) in layout {
        if !equals(&t[key], u64::from(want)) {
            return Err(BundleError::new(
                Code::Tokens,
                format!("tokens.{key} is {}, the token layout needs {want}", t[key]),
            ));
        }
    }
    let lc = t["location_classes"]
        .as_object()
        .unwrap_or_else(|| unreachable!("checked by shape"));
    for kind in LocationKind::ALL {
        match lc.get(kind.as_str()) {
            None => {
                return Err(BundleError::new(
                    Code::Tokens,
                    format!(
                        "tokens.location_classes lacks location kind {}",
                        kind.as_str()
                    ),
                ));
            }
            Some(c) if !equals(c, u64::from(kind.as_u8())) => {
                return Err(BundleError::new(
                    Code::Tokens,
                    format!(
                        "tokens.location_classes maps {} to {c}, its id is {}",
                        kind.as_str(),
                        kind.as_u8()
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(name) = lc.keys().find(|k| {
        !LocationKind::ALL
            .iter()
            .any(|kind| kind.as_str() == k.as_str())
    }) {
        return Err(BundleError::new(
            Code::Tokens,
            format!(
                "tokens.location_classes names location kind {name:?}, which this engine does not know"
            ),
        ));
    }
    // 11.
    let classes_ok = m["classes"].as_array().is_some_and(|a| {
        a.len() == CLASSES.len() && a.iter().zip(CLASSES).all(|(x, c)| x.as_str() == Some(c))
    });
    if !classes_ok {
        return Err(BundleError::new(
            Code::Classes,
            format!("classes must be exactly {CLASSES:?}"),
        ));
    }
    // 12.
    check_order(&thresholds)?;
    let name = m["name"].as_str().unwrap_or_default().to_owned();
    let version = m["version"].as_str().unwrap_or_default().to_owned();
    let line = m["line"].as_str().unwrap_or_default().to_owned();
    Ok(Manifest {
        name,
        version,
        line,
        thresholds,
        gates_passed,
        prefilter,
        format,
    })
}

/// Check 12 (B10): `detect <= block` for each sensitivity, and no threshold
/// rises from `low` to `medium` to `high`. Range and finiteness are checked
/// by check 5.
fn check_order(t: &Thresholds) -> Result<(), BundleError> {
    let err = |d: String| Err(BundleError::new(Code::Thresholds, d));
    for (name, p) in [("low", t.low), ("medium", t.medium), ("high", t.high)] {
        if !(p.detect.is_finite() && p.block.is_finite()) {
            return err(format!("thresholds.{name} is not finite"));
        }
        if p.detect > p.block {
            return err(format!(
                "thresholds.{name}.detect {} is greater than its block {}",
                p.detect, p.block
            ));
        }
    }
    for (a, pa, b, pb) in [
        ("low", t.low, "medium", t.medium),
        ("medium", t.medium, "high", t.high),
    ] {
        if pb.detect > pa.detect {
            return err(format!(
                "thresholds.{b}.detect {} is greater than thresholds.{a}.detect {}",
                pb.detect, pa.detect
            ));
        }
        if pb.block > pa.block {
            return err(format!(
                "thresholds.{b}.block {} is greater than thresholds.{a}.block {}",
                pb.block, pa.block
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_and_label() {
        assert!(is_semver("0.1.0"));
        assert!(is_semver("10.200.3"));
        assert!(!is_semver("01.0.0"));
        assert!(!is_semver("1.0"));
        assert!(!is_semver("1.0.0-rc1"));
        assert!(!is_semver("1234567890.0.0"));
        assert!(is_label("general"));
        assert!(!is_label("General"));
        assert!(!is_label("-x"));
    }

    #[test]
    fn integers_follow_json_schema() {
        assert_eq!(integer(&serde_json::json!(1), "").unwrap(), 1);
        assert_eq!(integer(&serde_json::json!(1.0), "").unwrap(), 1);
        assert!(integer(&serde_json::json!(1.5), "").is_err());
        assert!(integer(&serde_json::json!("1"), "").is_err());
    }
}
