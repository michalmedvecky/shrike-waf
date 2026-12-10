//! The engine config `spec` (spec 9.5) and its JSON Schema.
//!
//! ```yaml
//! spec:
//!   model: sha256:<digest>        # or builtin:<name>
//!   sensitivity: medium           # low | medium | high
//!   thresholds: null              # or {detect: 0.62, block: 0.97}
//!   locations: all                # or a list of location kinds
//!   max_windows: 32
//!   runtime:
//!     provider: cpu               # cuda and tensorrt are reserved for M4
//!     workers: auto               # or 1 to 64
//! ```

use serde_json::{Map, Value, json};
use shrike_core::{ArtifactRef, ConfigError, ConfigIssue, LocationKind};

use crate::bundle::{ThresholdPair, Thresholds};

/// The default `max_windows` (spec 9.1).
pub const DEFAULT_MAX_WINDOWS: usize = 32;
/// The largest `max_windows`: inference time per request stays bounded.
pub const MAX_MAX_WINDOWS: usize = 256;
/// The most inference workers.
pub const MAX_WORKERS: usize = 64;
/// The most workers `auto` picks.
pub const MAX_AUTO_WORKERS: usize = 8;

/// A sensitivity (spec 9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    /// Fewest false positives.
    Low,
    /// The default.
    Medium,
    /// Most detections.
    High,
}

impl Sensitivity {
    /// The bundle's thresholds for this sensitivity.
    pub fn pick(self, t: &Thresholds) -> ThresholdPair {
        match self {
            Sensitivity::Low => t.low,
            Sensitivity::Medium => t.medium,
            Sensitivity::High => t.high,
        }
    }
}

/// Where the thresholds come from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThresholdChoice {
    /// The bundle's calibrated pair for a sensitivity.
    Sensitivity(Sensitivity),
    /// Explicit thresholds; they replace the bundle's (spec 9.5).
    Explicit(ThresholdPair),
}

/// How many inference workers to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Workers {
    /// Half the CPUs the process may use, from 1 to 8.
    Auto,
    /// Exactly this many.
    Fixed(usize),
}

impl Workers {
    /// The number of workers.
    pub fn resolve(self) -> usize {
        match self {
            Workers::Fixed(n) => n,
            Workers::Auto => std::thread::available_parallelism()
                .map_or(1, |n| n.get() / 2)
                .clamp(1, MAX_AUTO_WORKERS),
        }
    }
}

/// A validated `spec`.
#[derive(Debug, Clone, PartialEq)]
pub struct MlConfig {
    /// The model bundle.
    pub model: ArtifactRef,
    /// Thresholds.
    pub thresholds: ThresholdChoice,
    /// Location kinds scored, by id.
    pub locations: [bool; 16],
    /// The window budget per request (spec 9.1).
    pub max_windows: usize,
    /// Inference workers.
    pub workers: Workers,
}

impl MlConfig {
    /// Whether fields of `kind` are scored.
    pub fn scores(&self, kind: LocationKind) -> bool {
        self.locations[usize::from(kind.as_u8())]
    }

    /// Validates `spec`; every problem is reported, each with a JSON Pointer.
    pub fn parse(spec: &Value) -> Result<MlConfig, ConfigError> {
        let empty = Map::new();
        let map = match spec {
            Value::Object(m) => m,
            Value::Null => &empty,
            _ => return Err(ConfigError::single("", "must be an object")),
        };
        let mut issues = Vec::new();
        let mut bad = |path: &str, message: &str| {
            issues.push(ConfigIssue {
                path: path.to_owned(),
                message: message.to_owned(),
            })
        };
        let mut model = None;
        let mut sensitivity = None;
        let mut explicit = None;
        let mut locations = [true; 16];
        let mut max_windows = DEFAULT_MAX_WINDOWS;
        let mut workers = Workers::Auto;
        for (key, v) in map {
            match key.as_str() {
                "model" => match v.as_str().map(str::parse::<ArtifactRef>) {
                    Some(Ok(r)) => model = Some(r),
                    _ => bad(
                        "/model",
                        "must be builtin:<name> or sha256:<64 lowercase hex digits>",
                    ),
                },
                "sensitivity" => match v.as_str() {
                    Some("low") => sensitivity = Some(Sensitivity::Low),
                    Some("medium") => sensitivity = Some(Sensitivity::Medium),
                    Some("high") => sensitivity = Some(Sensitivity::High),
                    _ => bad("/sensitivity", "must be one of low, medium, high"),
                },
                "thresholds" => match v {
                    Value::Null => {}
                    Value::Object(t) => {
                        let num = |k: &str| {
                            t.get(k)
                                .and_then(Value::as_f64)
                                .filter(|x| (0.0..=1.0).contains(x))
                        };
                        let unknown = t.keys().any(|k| k != "detect" && k != "block");
                        match (num("detect"), num("block")) {
                            (Some(detect), Some(block)) if !unknown && detect <= block => {
                                explicit = Some(ThresholdPair { detect, block });
                            }
                            (Some(_), Some(_)) if !unknown => {
                                bad("/thresholds", "detect must not be greater than block");
                            }
                            _ => bad(
                                "/thresholds",
                                "must be null or {detect, block} with numbers from 0 to 1",
                            ),
                        }
                    }
                    _ => bad(
                        "/thresholds",
                        "must be null or {detect, block} with numbers from 0 to 1",
                    ),
                },
                "locations" => match parse_locations(v) {
                    Ok(l) => locations = l,
                    Err(m) => bad("/locations", m),
                },
                "max_windows" => match v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| (1..=MAX_MAX_WINDOWS).contains(n))
                {
                    Some(n) => max_windows = n,
                    None => bad("/max_windows", "must be an integer from 1 to 256"),
                },
                "runtime" => match v {
                    Value::Object(rt) => {
                        for (k, rv) in rt {
                            match k.as_str() {
                                "provider" => match rv.as_str() {
                                    Some("cpu") => {}
                                    Some("cuda" | "tensorrt") => bad(
                                        "/runtime/provider",
                                        "cuda and tensorrt are reserved for the GPU tier and not available in this build; use cpu",
                                    ),
                                    _ => bad("/runtime/provider", "must be cpu"),
                                },
                                "workers" => match rv {
                                    Value::String(s) if s == "auto" => workers = Workers::Auto,
                                    _ => match rv
                                        .as_u64()
                                        .and_then(|n| usize::try_from(n).ok())
                                        .filter(|n| (1..=MAX_WORKERS).contains(n))
                                    {
                                        Some(n) => workers = Workers::Fixed(n),
                                        None => bad(
                                            "/runtime/workers",
                                            "must be auto or an integer from 1 to 64",
                                        ),
                                    },
                                },
                                _ => bad(
                                    &format!("/runtime/{}", k.chars().take(64).collect::<String>()),
                                    "unknown key",
                                ),
                            }
                        }
                    }
                    Value::Null => {}
                    _ => bad("/runtime", "must be an object"),
                },
                _ => bad(
                    &format!("/{}", key.chars().take(64).collect::<String>()),
                    "unknown key",
                ),
            }
        }
        if model.is_none() && !map.contains_key("model") {
            bad(
                "/model",
                "is required: builtin:<name> or sha256:<digest> of an uploaded bundle",
            );
        }
        if explicit.is_some() && sensitivity.is_some() {
            bad(
                "/thresholds",
                "give either sensitivity or thresholds, not both",
            );
        }
        if !issues.is_empty() {
            return Err(ConfigError::new(issues));
        }
        let thresholds = match explicit {
            Some(p) => ThresholdChoice::Explicit(p),
            None => ThresholdChoice::Sensitivity(sensitivity.unwrap_or(Sensitivity::Medium)),
        };
        Ok(MlConfig {
            model: model.unwrap_or_else(|| unreachable!("checked above")),
            thresholds,
            locations,
            max_windows,
            workers,
        })
    }
}

fn parse_locations(v: &Value) -> Result<[bool; 16], &'static str> {
    const MSG: &str = "must be all or a non-empty list of distinct location kinds";
    if v.as_str() == Some("all") {
        return Ok([true; 16]);
    }
    let list = v.as_array().filter(|a| !a.is_empty()).ok_or(MSG)?;
    let mut out = [false; 16];
    for item in list {
        let kind = item
            .as_str()
            .and_then(|s| LocationKind::ALL.into_iter().find(|k| k.as_str() == s))
            .ok_or(MSG)?;
        let slot = &mut out[usize::from(kind.as_u8())];
        if *slot {
            return Err(MSG);
        }
        *slot = true;
    }
    Ok(out)
}

/// The JSON Schema of `spec` (served by the API).
pub fn schema() -> Value {
    let kinds: Vec<&str> = LocationKind::ALL.iter().map(|k| k.as_str()).collect();
    let fraction = json!({"type": "number", "minimum": 0, "maximum": 1});
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "ml engine config",
        "description": "The general attack classifier (spec 9). Exactly one of sensitivity and thresholds may be given; without either, sensitivity is medium.",
        "type": "object",
        "additionalProperties": false,
        "required": ["model"],
        "properties": {
            "model": {
                "description": "The model bundle: builtin:<name> or sha256:<digest> of an uploaded artifact.",
                "type": "string",
                "pattern": "^(builtin:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|sha256:[0-9a-f]{64})$"
            },
            "sensitivity": {"enum": ["low", "medium", "high"], "default": "medium"},
            "thresholds": {
                "oneOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["detect", "block"],
                        "properties": {"detect": fraction, "block": fraction}
                    }
                ],
                "default": null
            },
            "locations": {
                "oneOf": [
                    {"const": "all"},
                    {"type": "array", "minItems": 1, "uniqueItems": true, "items": {"enum": kinds}}
                ],
                "default": "all"
            },
            "max_windows": {"type": "integer", "minimum": 1, "maximum": MAX_MAX_WINDOWS, "default": DEFAULT_MAX_WINDOWS},
            "runtime": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "provider": {"enum": ["cpu"], "default": "cpu"},
                    "workers": {
                        "oneOf": [
                            {"const": "auto"},
                            {"type": "integer", "minimum": 1, "maximum": MAX_WORKERS}
                        ],
                        "default": "auto"
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn defaults() {
        let c = MlConfig::parse(&json!({"model": D})).unwrap();
        assert_eq!(
            c.thresholds,
            ThresholdChoice::Sensitivity(Sensitivity::Medium)
        );
        assert_eq!(c.max_windows, 32);
        assert_eq!(c.workers, Workers::Auto);
        assert!(LocationKind::ALL.iter().all(|k| c.scores(*k)));
        assert!((1..=MAX_AUTO_WORKERS).contains(&Workers::Auto.resolve()));
    }

    #[test]
    fn the_spec_example_parses() {
        let c = MlConfig::parse(&json!({
            "model": "builtin:general", "sensitivity": "high", "thresholds": null,
            "locations": "all", "max_windows": 32,
            "runtime": {"provider": "cpu", "workers": "auto"}
        }))
        .unwrap();
        assert_eq!(c.model, ArtifactRef::Builtin("general".into()));
        assert_eq!(
            c.thresholds,
            ThresholdChoice::Sensitivity(Sensitivity::High)
        );
    }

    #[test]
    fn explicit_thresholds_and_locations() {
        let c = MlConfig::parse(&json!({
            "model": D, "thresholds": {"detect": 0.62, "block": 0.97},
            "locations": ["query", "json"], "max_windows": 4, "runtime": {"workers": 3}
        }))
        .unwrap();
        assert_eq!(
            c.thresholds,
            ThresholdChoice::Explicit(ThresholdPair {
                detect: 0.62,
                block: 0.97
            })
        );
        assert!(c.scores(LocationKind::Query) && c.scores(LocationKind::Json));
        assert!(!c.scores(LocationKind::Header));
        assert_eq!(c.workers.resolve(), 3);
    }

    #[test]
    fn every_problem_is_reported_with_its_path() {
        let e = MlConfig::parse(&json!({
            "model": "sha256:xyz", "sensitivity": "extreme", "thresholds": {"detect": 0.9, "block": 0.5},
            "locations": [], "max_windows": 0,
            "runtime": {"provider": "cuda", "workers": 0, "threads": 2}, "extra": 1
        }))
        .unwrap_err();
        let mut paths: Vec<&str> = e.issues().iter().map(|i| i.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "/extra",
                "/locations",
                "/max_windows",
                "/model",
                "/runtime/provider",
                "/runtime/threads",
                "/runtime/workers",
                "/sensitivity",
                "/thresholds"
            ]
        );
        let e = MlConfig::parse(&json!({})).unwrap_err();
        assert_eq!(e.issues()[0].path, "/model");
        let e = MlConfig::parse(
            &json!({"model": D, "sensitivity": "low", "thresholds": {"detect": 0.1, "block": 0.2}}),
        )
        .unwrap_err();
        assert!(
            e.to_string().contains("either sensitivity or thresholds"),
            "{e}"
        );
        assert!(MlConfig::parse(&json!({"model": D, "locations": ["query", "query"]})).is_err());
        assert!(MlConfig::parse(&json!({"model": D, "locations": ["fragment"]})).is_err());
        assert!(MlConfig::parse(&json!({"model": D, "max_windows": 257})).is_err());
        assert!(MlConfig::parse(&json!({"model": D, "runtime": {"workers": 65}})).is_err());
        assert!(MlConfig::parse(&json!([])).is_err());
    }

    #[test]
    fn schema_lists_every_key() {
        let s = schema();
        let keys: Vec<&String> = s["properties"].as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 6);
        assert_eq!(s["additionalProperties"], false);
    }
}
