//! Runs every prefilter and windowing golden vector in `testdata/windowing/`
//! (spec 9.1 steps 2 and 4, contract C6), each with the prefilter version
//! it was written for. The file format is described in
//! `testdata/windowing/README.md`. The Python bindings run the same vectors
//! (`bindings/python/tests/test_windowing.py`), so both give the same model
//! inputs.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use shrike_core::prefilter::{Prefilter, prefilter_clears};
use shrike_core::window::{self, NAME_SLOT, NameSlot, WINDOW_STRIDE};
use shrike_core::{LocationKind, PREFILTER_VERSION};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/windowing/vectors")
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
    assert!(out.len() >= 40, "vectors missing");
    out
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A byte value (README.md, "Bytes").
fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Array(parts) => parts.iter().flat_map(bytes).collect(),
        Value::Object(o) if o.contains_key("hex") => unhex(o["hex"].as_str().unwrap()),
        Value::Object(o) => o["repeat"]
            .as_str()
            .unwrap()
            .as_bytes()
            .repeat(o["count"].as_u64().unwrap() as usize),
        _ => panic!("bad byte value {v}"),
    }
}

fn kind(name: &str) -> LocationKind {
    LocationKind::ALL
        .into_iter()
        .find(|k| k.as_str() == name)
        .unwrap_or_else(|| panic!("unknown kind {name}"))
}

fn usize_of(v: &Value) -> usize {
    usize::try_from(v.as_u64().unwrap()).unwrap()
}

#[test]
fn golden_vectors() {
    for (name, case) in cases() {
        let version = u32::try_from(case["prefilter_version"].as_u64().unwrap()).unwrap();
        let prefilter = Prefilter::from_version(version)
            .unwrap_or_else(|| panic!("{name}: prefilter version {version} is not supported"));
        let kind = kind(case["kind"].as_str().unwrap());
        let value = bytes(&case["value"]);
        assert_eq!(value.len(), usize_of(&case["length"]), "{name}: length");

        let cleared = case["cleared"].as_bool().unwrap();
        assert_eq!(prefilter.clears(kind, &value), cleared, "{name}: prefilter");
        // Version 1 is the value rule; every later version gives the same
        // for every kind but the path, and clears at least what version 1
        // clears.
        if prefilter == Prefilter::V1 {
            assert_eq!(prefilter_clears(&value), cleared, "{name}: value rule");
            for p in Prefilter::ALL {
                if kind != LocationKind::Path {
                    assert_eq!(p.clears(kind, &value), cleared, "{name}: {p:?}");
                } else if cleared {
                    assert!(p.clears(kind, &value), "{name}: {p:?}");
                }
            }
        }
        assert_eq!(
            window::windows(&value).total(),
            usize_of(&case["window_count"]),
            "{name}: window count"
        );
        let want_windows = case["windows"].as_array().unwrap();
        let want_tokens = case["tokens"].as_array().unwrap();
        assert_eq!(want_windows.len(), want_tokens.len(), "{name}");
        if cleared {
            assert!(
                want_windows.is_empty(),
                "{name}: a cleared value has no windows"
            );
            continue;
        }

        // Format 2 (field-aware input): the name slot, then format 1's
        // value part.
        let slot = (case["format"] == 2).then(|| {
            let slot = NameSlot::new(kind, &bytes(&case["field_name"]));
            assert_eq!(
                slot.as_bytes(),
                bytes(&case["name_slot"]),
                "{name}: name slot"
            );
            slot
        });
        let got = window::windows(&value);
        assert_eq!(got.len(), want_windows.len(), "{name}: windows used");
        for (k, ((w, range), tokens)) in got.zip(want_windows).zip(want_tokens).enumerate() {
            let (start, end) = (usize_of(&range[0]), usize_of(&range[1]));
            assert_eq!(w.start(), start, "{name}: window {k} start");
            assert_eq!(w.bytes(), &value[start..end], "{name}: window {k} bytes");
            let want: Vec<u16> = tokens
                .as_array()
                .unwrap()
                .iter()
                .map(|t| u16::try_from(t.as_u64().unwrap()).unwrap())
                .collect();
            match &slot {
                None => assert_eq!(w.tokens(kind).as_slice(), want, "{name}: window {k} tokens"),
                Some(slot) => assert_eq!(
                    w.tokens_v2(kind, slot).as_slice(),
                    want,
                    "{name}: window {k} tokens"
                ),
            }
        }
    }
}

/// Every supported prefilter version has vectors, and the newest is
/// [`PREFILTER_VERSION`].
#[test]
fn vectors_cover_every_prefilter_version() {
    let cases = cases();
    for p in Prefilter::ALL {
        for cleared in [false, true] {
            assert!(
                cases.iter().any(|(_, c)| {
                    c["prefilter_version"].as_u64() == Some(u64::from(p.version()))
                        && c["cleared"].as_bool() == Some(cleared)
                }),
                "no vector of {p:?} with cleared {cleared}"
            );
        }
    }
    assert_eq!(PREFILTER_VERSION, Prefilter::NEWEST.version());
}

/// Every location kind and the long-field cases are covered by the vectors.
#[test]
fn vectors_cover_every_kind_and_edge_length() {
    let cases = cases();
    for k in LocationKind::ALL {
        assert!(
            cases
                .iter()
                .any(|(_, c)| c["kind"] == k.as_str() && !c["cleared"].as_bool().unwrap()),
            "no scored vector of kind {}",
            k.as_str()
        );
    }
    for len in [0, 1, 256, 257, 448, 449, 1600, 1601, 65_536] {
        assert!(
            cases.iter().any(|(_, c)| usize_of(&c["length"]) == len),
            "no vector of length {len}"
        );
    }
}

/// A very long value is windowed with bounded work: only the 8 windows used
/// are touched, whatever the length.
#[test]
fn very_long_value() {
    let value = vec![b'\''; 16 << 20];
    assert!(!prefilter_clears(&value));
    let ws: Vec<_> = window::windows(&value).collect();
    assert_eq!(ws.len(), 8);
    assert_eq!(ws[7].start() + ws[7].bytes().len(), value.len());
    let total = window::windows(&value).total();
    assert_eq!(total, 1 + (value.len() - 256).div_ceil(192));
    assert_eq!(ws[3].start(), 3 * WINDOW_STRIDE);
    assert_eq!(ws[4].start(), (total - 4) * WINDOW_STRIDE);
}

/// Format-2 vectors cover every kind, the name cut and lowercasing, an
/// empty name and non-UTF-8 name bytes; the other vectors are format 1.
#[test]
fn format_2_vectors_cover_the_name_slot() {
    let cases = cases();
    let f2: Vec<_> = cases.iter().filter(|(_, c)| c["format"] == 2).collect();
    for (name, c) in &cases {
        assert!(
            c["format"].is_null() || c["format"] == 2,
            "{name}: format is absent (1) or 2"
        );
        assert_eq!(
            c["format"] == 2,
            c["field_name"].is_string()
                || c["field_name"].is_object()
                || c["field_name"].is_array(),
            "{name}: field_name only in format 2"
        );
    }
    for k in LocationKind::ALL {
        assert!(
            f2.iter()
                .any(|(_, c)| c["kind"] == k.as_str() && !c["cleared"].as_bool().unwrap()),
            "no format-2 vector of kind {}",
            k.as_str()
        );
    }
    let names: Vec<Vec<u8>> = f2.iter().map(|(_, c)| bytes(&c["field_name"])).collect();
    assert!(
        names.iter().any(|n| n.len() > NAME_SLOT),
        "a name over 32 bytes"
    );
    assert!(
        names.iter().any(|n| n.len() == NAME_SLOT),
        "a name of 32 bytes"
    );
    assert!(names.iter().any(Vec::is_empty), "an empty name");
    assert!(
        names.iter().any(|n| std::str::from_utf8(n).is_err()),
        "non-UTF-8 name bytes"
    );
    assert!(
        f2.iter().any(|(_, c)| c["kind"] == "header"
            && bytes(&c["field_name"]).iter().any(u8::is_ascii_uppercase)),
        "a header name with upper-case letters"
    );
}
