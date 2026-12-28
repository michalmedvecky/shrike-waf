//! `vectors.jsonl` (contract C6, "Golden vectors"): load check 15.
//!
//! The record schema depends on the bundle format: format 2 (the
//! field-aware input, `dev-docs/ml/field-aware-input.md`) requires
//! `name_base64` in every record, format 1 refuses it.

use shrike_core::LocationKind;

use super::manifest::{CLASSES, Format};
use super::{BundleError, Code, json};

/// The most records a vectors file may hold.
pub const MAX_RECORDS: usize = 10_000;
/// The fewest records with non-empty `windows` (spec 9.3).
pub const MIN_WITH_WINDOWS: usize = 200;
/// The longest decoded value of a record.
pub const MAX_VALUE_BYTES: usize = 65_536;
/// The longest decoded name of a format-2 record.
pub const MAX_NAME_BYTES: usize = 1_024;
/// The most windows of one record (C6: at most 8 windows per field).
pub const MAX_WINDOWS: usize = 8;
/// The longest line. A record of the largest value (87,384 base64
/// characters) with 8 windows of 8 probabilities fits with room to spare;
/// the limit keeps a hostile line from becoming a huge JSON tree.
pub const MAX_LINE_BYTES: usize = 128 << 10;

/// One golden vector: a field and the expected probabilities of each of its
/// windows.
#[derive(Debug, Clone, PartialEq)]
pub struct Vector {
    /// Unique id, named in errors.
    pub id: String,
    /// The field's location kind.
    pub kind: LocationKind,
    /// The field's decoded bytes.
    pub value: Vec<u8>,
    /// The field's C5 name, before the name slot cuts and lowercases it.
    /// Always empty in format 1.
    pub name: Vec<u8>,
    /// Expected probabilities, 8 per window, in window order.
    pub windows: Vec<[f64; 8]>,
}

fn err(detail: impl Into<String>) -> BundleError {
    BundleError::new(Code::Vectors, detail)
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Check 15: parses every record of a bundle of `format`.
pub fn parse(bytes: &[u8], format: Format) -> Result<Vec<Vector>, BundleError> {
    let text = std::str::from_utf8(bytes).map_err(|_| err("vectors.jsonl is not valid UTF-8"))?;
    if text.is_empty() {
        return Err(err("vectors.jsonl is empty"));
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err(err("the last line of vectors.jsonl does not end in LF"));
    };
    let mut out: Vec<Vector> = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for (i, line) in body.split('\n').enumerate() {
        let n = i + 1;
        if out.len() == MAX_RECORDS {
            return Err(err(format!(
                "vectors.jsonl holds more than {MAX_RECORDS} records"
            )));
        }
        if line.is_empty() {
            return Err(err(format!("line {n} is empty")));
        }
        if line.ends_with('\r') {
            return Err(err(format!("line {n} ends in CR LF, lines end in LF")));
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(err(format!(
                "line {n} is {} bytes, at most {MAX_LINE_BYTES} are allowed",
                line.len()
            )));
        }
        let v = json::parse(line).map_err(|e| err(format!("line {n}: {e}")))?;
        let m = v
            .as_object()
            .ok_or_else(|| err(format!("line {n}: not a JSON object")))?;
        for k in m.keys() {
            let known = match k.as_str() {
                "id" | "kind" | "label" | "value_base64" | "windows" => true,
                "name_base64" => format == Format::V2,
                _ => false,
            };
            if !known {
                return Err(err(format!(
                    "line {n}: unknown key {:?}",
                    k.chars().take(64).collect::<String>()
                )));
            }
        }
        let field = |k: &str| {
            m.get(k)
                .ok_or_else(|| err(format!("line {n}: required key {k:?} is missing")))
        };
        let id = field("id")?
            .as_str()
            .filter(|s| valid_id(s))
            .ok_or_else(|| {
                err(format!(
                    "line {n}: id must be 1 to 64 bytes of A-Z a-z 0-9 _ . -"
                ))
            })?
            .to_owned();
        if !ids.insert(id.clone()) {
            return Err(err(format!("vector {id:?} appears twice")));
        }
        let kind_name = field("kind")?.as_str().unwrap_or_default();
        let kind = LocationKind::ALL
            .into_iter()
            .find(|k| k.as_str() == kind_name)
            .ok_or_else(|| {
                err(format!(
                    "vector {id:?}: kind is not a location kind this engine knows"
                ))
            })?;
        let label = field("label")?.as_str().unwrap_or_default();
        if !CLASSES.contains(&label) {
            return Err(err(format!(
                "vector {id:?}: label is not one of the classes"
            )));
        }
        let value = field("value_base64")?
            .as_str()
            .and_then(shrike_core::base64::decode)
            .ok_or_else(|| {
                err(format!(
                    "vector {id:?}: value_base64 is not canonical padded base64"
                ))
            })?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(err(format!(
                "vector {id:?}: the value is {} bytes, at most {MAX_VALUE_BYTES} are allowed",
                value.len()
            )));
        }
        let name = match format {
            Format::V1 => Vec::new(),
            Format::V2 => field("name_base64")?
                .as_str()
                .and_then(shrike_core::base64::decode)
                .ok_or_else(|| {
                    err(format!(
                        "vector {id:?}: name_base64 is not canonical padded base64"
                    ))
                })?,
        };
        if name.len() > MAX_NAME_BYTES {
            return Err(err(format!(
                "vector {id:?}: the name is {} bytes, at most {MAX_NAME_BYTES} are allowed",
                name.len()
            )));
        }
        let windows = field("windows")?
            .as_array()
            .ok_or_else(|| err(format!("vector {id:?}: windows must be an array")))?;
        if windows.len() > MAX_WINDOWS {
            return Err(err(format!(
                "vector {id:?}: {} windows, a field has at most {MAX_WINDOWS}",
                windows.len()
            )));
        }
        let mut parsed = Vec::with_capacity(windows.len());
        for (w, probs) in windows.iter().enumerate() {
            let probs = probs.as_array().filter(|a| a.len() == 8).ok_or_else(|| {
                err(format!(
                    "vector {id:?} window {w}: must be an array of 8 probabilities"
                ))
            })?;
            let mut p = [0.0; 8];
            for (slot, x) in p.iter_mut().zip(probs) {
                *slot = x
                    .as_f64()
                    .filter(|x| (0.0..=1.0).contains(x))
                    .ok_or_else(|| {
                        err(format!(
                            "vector {id:?} window {w}: probabilities must be numbers from 0 to 1"
                        ))
                    })?;
            }
            parsed.push(p);
        }
        out.push(Vector {
            id,
            kind,
            value,
            name,
            windows: parsed,
        });
    }
    let with_windows = out.iter().filter(|v| !v.windows.is_empty()).count();
    if with_windows < MIN_WITH_WINDOWS {
        return Err(err(format!(
            "{with_windows} vectors have windows, at least {MIN_WITH_WINDOWS} are needed"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(valid_id("sqli-0001"));
        assert!(valid_id("a.b_c"));
        assert!(!valid_id(""));
        assert!(!valid_id("a b"));
        assert!(!valid_id(&"a".repeat(65)));
    }
}
