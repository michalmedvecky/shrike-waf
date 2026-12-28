//! The bundle loader against the fixtures of `testdata/model-bundle/`
//! (contract C6, CI check b): the valid bundle loads, and every invalid one
//! fails with the code `cases.json` names.

use std::path::PathBuf;
use std::time::Instant;

use engine_ml::bundle::{self, Code, Format, GOLDEN_TOLERANCE, MAX_BUNDLE_BYTES};
use serde_json::Value;
use shrike_core::prefilter::Prefilter;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/model-bundle")
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(dir().join(rel)).unwrap_or_else(|e| panic!("reading {rel}: {e}"))
}

#[test]
fn the_valid_bundle_loads() {
    let bytes = read("valid/tiny.swm");
    let start = Instant::now();
    let loaded = bundle::load(&bytes, 2).unwrap();
    let took = start.elapsed();
    assert_eq!(loaded.sessions.len(), 2);
    assert_eq!(loaded.manifest.name, "fixture");
    assert_eq!(loaded.manifest.version, "0.1.0");
    assert_eq!(loaded.manifest.line, "public");
    assert!(!loaded.manifest.gates_passed);
    assert_eq!(loaded.manifest.thresholds.medium.detect, 0.5);
    assert_eq!(loaded.manifest.thresholds.medium.block, 0.9);
    assert!(loaded.golden_windows >= 200, "{}", loaded.golden_windows);
    eprintln!(
        "loaded the fixture bundle with 2 sessions and {} golden windows each in {took:?}",
        loaded.golden_windows
    );
}

/// A bundle of prefilter version 2 loads, and its golden check runs with
/// version 2: its extra vector, a plain path with no windows, passes only
/// because version 2 clears it (`invalid/golden-prefilter-1-path.swm` is the
/// same bundle with version 1). The fixture bundle keeps version 1.
#[test]
fn bundles_of_every_prefilter_version_load() {
    let tiny = bundle::load(&read("valid/tiny.swm"), 1).unwrap();
    assert_eq!(tiny.manifest.prefilter, Prefilter::V1);
    let v2 = bundle::load(&read("valid/prefilter-2.swm"), 1).unwrap();
    assert_eq!(v2.manifest.prefilter, Prefilter::V2);
    assert_eq!(v2.golden_windows, tiny.golden_windows);
}

/// A bundle of format 2 (the field-aware input) loads, and its golden check
/// runs every record with its name (`invalid/golden-format-2-*` are the same
/// vectors with a name swapped or changed). Format 1 bundles load as before.
#[test]
fn bundles_of_both_formats_load() {
    let tiny = bundle::load(&read("valid/tiny.swm"), 1).unwrap();
    assert_eq!(tiny.manifest.format, Format::V1);
    let v2 = bundle::load(&read("valid/format-2.swm"), 2).unwrap();
    assert_eq!(v2.manifest.format, Format::V2);
    assert_eq!(v2.sessions.len(), 2);
    assert!(
        v2.golden_windows > tiny.golden_windows,
        "{}",
        v2.golden_windows
    );
    bundle::precheck(&read("valid/format-2.swm")).unwrap();
}

/// Format-2 vectors carry the records field-aware-input.md requires, so
/// that check 16 covers the name code.
#[test]
fn format_2_vectors_cover_the_name_rules() {
    use shrike_core::LocationKind;
    use shrike_core::window::NameSlot;
    let vectors = bundle::vectors::parse(&read("vectors-format-2.jsonl"), Format::V2).unwrap();
    let with = |f: &dyn Fn(&bundle::vectors::Vector) -> bool| {
        vectors.iter().any(|v| !v.windows.is_empty() && f(v))
    };
    assert!(with(&|v| v.name.len() > 32));
    assert!(with(&|v| v.kind == LocationKind::QueryName
        && !v.name.is_empty()
        && NameSlot::new(v.kind, &v.name).as_bytes().is_empty()));
    assert!(with(&|v| v.kind == LocationKind::Path));
    assert!(with(&|v| v.kind == LocationKind::BodyRaw));
    assert!(with(
        &|v| v.kind == LocationKind::Header && v.name.iter().any(u8::is_ascii_uppercase)
    ));
    assert!(with(
        &|v| v.kind == LocationKind::Json && v.name == b"a.b[0].c.d"
    ));
    assert!(with(&|v| std::str::from_utf8(&v.name).is_err()));
    // One value under two names whose scores differ.
    let pair: Vec<_> = vectors
        .iter()
        .filter(|v| v.id.starts_with("name-pair-"))
        .collect();
    assert_eq!(pair.len(), 2);
    assert_eq!(pair[0].value, pair[1].value);
    assert_ne!(pair[0].name, pair[1].name);
    let gap = pair[0].windows[0]
        .iter()
        .zip(&pair[1].windows[0])
        .map(|(a, b)| (a - b).abs())
        .fold(0.0, f64::max);
    assert!(gap > 10.0 * GOLDEN_TOLERANCE, "{gap}");
    // Format 1 refuses format-2 records, format 2 refuses format-1 ones.
    assert_eq!(
        bundle::vectors::parse(&read("vectors-format-2.jsonl"), Format::V1)
            .unwrap_err()
            .code,
        Code::Vectors
    );
    assert_eq!(
        bundle::vectors::parse(&read("vectors.jsonl"), Format::V2)
            .unwrap_err()
            .code,
        Code::Vectors
    );
}

/// As `runtime_agrees_with_the_generator_far_within_tolerance`, for the
/// format-2 bundle: the engine's NameSlot and tokens_v2 against the
/// bindings' `tokens(..., name=, format=2)` run by the Python runtime.
#[test]
fn format_2_runtime_agrees_with_the_generator_far_within_tolerance() {
    use shrike_core::window::NameSlot;
    let loaded = bundle::load(&read("valid/format-2.swm"), 1).unwrap();
    let mut session = loaded.sessions.into_iter().next().unwrap();
    let vectors = bundle::vectors::parse(&read("vectors-format-2.jsonl"), Format::V2).unwrap();
    let mut worst = 0.0f64;
    for v in &vectors {
        if loaded.manifest.prefilter.clears(v.kind, &v.value) {
            continue;
        }
        let slot = NameSlot::new(v.kind, &v.name);
        for (w, window) in shrike_core::window::windows(&v.value).enumerate() {
            let toks: Vec<i64> = window
                .tokens_v2(v.kind, &slot)
                .iter()
                .map(|&t| i64::from(t))
                .collect();
            let probs = engine_ml::session::run(&mut session, &toks, 1).unwrap();
            for (got, want) in probs.iter().zip(&v.windows[w]) {
                worst = worst.max((f64::from(*got) - want).abs());
            }
        }
    }
    assert!(
        worst < 1e-4,
        "largest difference {worst} (tolerance {GOLDEN_TOLERANCE})"
    );
}

#[test]
fn every_invalid_bundle_fails_with_its_code() {
    let cases: Value = serde_json::from_slice(&read("cases.json")).unwrap();
    let cases = cases.as_object().unwrap();
    assert!(cases.len() >= 100, "{}", cases.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut wrong = Vec::new();
    for (name, case) in cases {
        let want = case["code"].as_str().unwrap();
        let bytes = read(&format!("invalid/{name}.swm"));
        match bundle::load(&bytes, 1) {
            Ok(_) => wrong.push(format!("{name}: loaded, expected {want}")),
            Err(e) => {
                let message = e.message();
                assert!(
                    message.len() <= bundle::MAX_MESSAGE_BYTES,
                    "{name}: {message}"
                );
                assert!(
                    message.starts_with(&format!("{}: ", e.code.as_str())),
                    "{message}"
                );
                if e.code.as_str() != want {
                    wrong.push(format!("{name}: {message}, expected {want}"));
                }
                eprintln!("{name}: {message}");
                seen.insert(e.code.as_str());
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Every code but the artifact store's (tested with the engine) and the
    // 64 MiB limit (below) has a committed fixture.
    for code in Code::ALL {
        if code != Code::Artifact {
            assert!(
                seen.contains(code.as_str()),
                "no fixture for {}",
                code.as_str()
            );
        }
    }
}

#[test]
fn a_bundle_over_64_mib_is_refused_before_anything_else() {
    let bytes = vec![0u8; MAX_BUNDLE_BYTES + 512];
    let e = bundle::load(&bytes, 1).unwrap_err();
    assert_eq!(e.code, Code::Size, "{e}");
}

/// The golden check also holds far below its tolerance: the expected
/// probabilities come from the Python `onnxruntime` of the same version, so
/// the Rust runtime should agree to float rounding on both CI
/// architectures (C6 CI check d).
#[test]
fn runtime_agrees_with_the_generator_far_within_tolerance() {
    let bytes = read("valid/tiny.swm");
    let loaded = bundle::load(&bytes, 1).unwrap();
    let mut session = loaded.sessions.into_iter().next().unwrap();
    let vectors = bundle::vectors::parse(&read("vectors.jsonl"), Format::V1).unwrap();
    let mut worst = 0.0f64;
    for v in &vectors {
        if loaded.manifest.prefilter.clears(v.kind, &v.value) {
            continue;
        }
        for (w, window) in shrike_core::window::windows(&v.value).enumerate() {
            let toks: Vec<i64> = window
                .tokens(v.kind)
                .iter()
                .map(|&t| i64::from(t))
                .collect();
            let probs = engine_ml::session::run(&mut session, &toks, 1).unwrap();
            for (got, want) in probs.iter().zip(&v.windows[w]) {
                worst = worst.max((f64::from(*got) - want).abs());
            }
        }
    }
    assert!(
        worst < 1e-4,
        "largest difference {worst} (tolerance {GOLDEN_TOLERANCE})"
    );
}

/// C6 CI check e: the kinds the engine knows, with their ids, are exactly
/// the schema's required `location_classes`.
#[test]
fn location_kinds_match_the_manifest_schema() {
    let schema: Value = serde_json::from_slice(
        &std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../dev-docs/contracts/model-bundle/manifest.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let lc = &schema["properties"]["tokens"]["properties"]["location_classes"];
    let required: Vec<&str> = lc["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let kinds: Vec<&str> = shrike_core::LocationKind::ALL
        .iter()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(required, kinds);
    for k in shrike_core::LocationKind::ALL {
        assert_eq!(
            lc["properties"][k.as_str()]["const"].as_u64(),
            Some(u64::from(k.as_u8())),
            "{}",
            k.as_str()
        );
    }
}

/// ONNX Runtime loads bytes with the ORT flatbuffer identifier (`ORTM` at
/// offset 4) as an ORT-format model unless the session forces the ONNX
/// format, and such a model would bypass check 14a. A protobuf whose first
/// field hides `ORTM` at offset 4 must load as the protobuf it is.
#[test]
fn ort_format_sniffing_is_off() {
    let mut polyglot = b"\x12\x06AAORTM".to_vec();
    assert_eq!(&polyglot[4..8], b"ORTM");
    polyglot.extend_from_slice(&read("model.onnx"));
    bundle::onnx::check(&polyglot).unwrap();
    engine_ml::session::load().unwrap();
    let weights = engine_ml::session::PrepackedWeights::new();
    let s = engine_ml::session::build(&polyglot, &weights)
        .expect("loaded as an ONNX protobuf, not sniffed as an ORT-format model");
    engine_ml::session::check_io(&s, Format::V1).unwrap();
}

#[test]
fn only_onnx_runtime_1_31_0_is_accepted() {
    use engine_ml::session::{ORT_VERSION, check_version};
    assert_eq!(ORT_VERSION, "1.31.0");
    assert!(check_version("1.31.0").is_ok());
    for other in ["1.31.1", "1.30.0", "1.32.0", "1.31", "1.31.0 ", ""] {
        let e = check_version(other).unwrap_err();
        assert!(e.contains("the engine needs 1.31.0"), "{e}");
    }
    // The installed library passed the check: bundles load.
    engine_ml::session::load().unwrap();
}
