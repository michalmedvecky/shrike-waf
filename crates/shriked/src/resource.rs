//! Resources (spec 6.3; schemas of contract C3): `Site`, `Policy`,
//! `EngineConfig` and `Exception`.
//!
//! The same schema is read from YAML files (origin `file`) and from the
//! API's JSON (origin `api`). A resource is held in its stored form:
//! resource-level defaults filled in, `EngineConfig.spec` exactly as sent.
//! [`Resource::to_json`] gives that form with `kind` and `origin`, as the
//! API and revision snapshots show it.

use std::fmt;

use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use shrike_core::pipeline::MAX_PATH_MATCH_BYTES;
use shrike_core::{FailMode, FieldRef, Mode, TransactionId, is_valid_engine_kind};

use crate::{parse_error, yaml};

/// The largest `Policy.body.max_bytes` (C3: daemon limit 16 MiB).
pub const MAX_BODY_BYTES: u64 = 16 << 20;
/// The largest `Exception.reason`, in bytes (C3).
pub const MAX_REASON_BYTES: usize = 1024;

/// Whether `s` is an RFC 1123 label: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The kind of a resource. Ordered by name, the order of revision
/// snapshots (C3: "ordered by kind then name").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    /// `EngineConfig`.
    EngineConfig,
    /// `Exception`.
    Exception,
    /// `Policy`.
    Policy,
    /// `Site`.
    Site,
}

impl Kind {
    /// The kind's name, as in resources and the API.
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::EngineConfig => "EngineConfig",
            Kind::Exception => "Exception",
            Kind::Policy => "Policy",
            Kind::Site => "Site",
        }
    }

    /// The kind named `s`.
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "EngineConfig" => Some(Kind::EngineConfig),
            "Exception" => Some(Kind::Exception),
            "Policy" => Some(Kind::Policy),
            "Site" => Some(Kind::Site),
            _ => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a resource comes from (C3 `Origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Loaded from `resources_dir`; read-only through the API.
    File,
    /// Created through the API, or one of the seeded defaults.
    Api,
    /// Delivered by the control plane (C10); read-only through the API.
    ControlPlane,
}

impl Origin {
    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Origin::File => "file",
            Origin::Api => "api",
            Origin::ControlPlane => "control_plane",
        }
    }

    /// The origin named `s`.
    pub fn parse(s: &str) -> Option<Origin> {
        match s {
            "file" => Some(Origin::File),
            "api" => Some(Origin::Api),
            "control_plane" => Some(Origin::ControlPlane),
            _ => None,
        }
    }
}

/// Where a delivered resource comes from (C3 `control_plane` beside
/// `origin`): the control plane's url and the config set that defines it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpSource {
    /// `control_plane.url`.
    pub url: String,
    /// The config set.
    pub config_set: String,
}

/// A key a resource accepts and ignores: `kind` (already used to pick the
/// type), `origin` and `control_plane` (read-only; a client may send them
/// back unchanged, and a bundle's `origin` is ignored, C10).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Ignored;

impl<'de> Deserialize<'de> for Ignored {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(d)?;
        Ok(Ignored)
    }
}

fn default_fail_mode() -> FailMode {
    FailMode::Open
}
fn default_deadline_ms() -> u32 {
    20
}
fn default_true() -> bool {
    true
}
fn default_body_max_bytes() -> u64 {
    131_072
}
fn default_block_status() -> u16 {
    403
}
fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// `Site`: binds a connector's site name to a policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    #[serde(default, skip_serializing)]
    kind: Ignored,
    #[serde(default, skip_serializing)]
    origin: Ignored,
    #[serde(default, skip_serializing)]
    control_plane: Ignored,
    /// The site name.
    pub name: String,
    /// The Policy it uses.
    pub policy: String,
    /// `open` (default) or `closed`.
    #[serde(default = "default_fail_mode")]
    pub fail_mode: FailMode,
    /// Deadline from receipt of the headers, 1 to 1000 ms (default 20).
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u32,
}

/// `Policy.body`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    /// Request the body when an engine needs it.
    #[serde(default = "default_true")]
    pub inspect: bool,
    /// The largest body prefix inspected.
    #[serde(default = "default_body_max_bytes")]
    pub max_bytes: u64,
}

impl Default for PolicyBody {
    fn default() -> Self {
        PolicyBody {
            inspect: true,
            max_bytes: default_body_max_bytes(),
        }
    }
}

/// `Policy.block`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBlock {
    /// The status of a block response.
    #[serde(default = "default_block_status")]
    pub status: u16,
}

impl Default for PolicyBlock {
    fn default() -> Self {
        PolicyBlock {
            status: default_block_status(),
        }
    }
}

/// One entry of `Policy.engines`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEngine {
    /// The EngineConfig to run.
    pub config: String,
    /// `off`, `detect` or `block`.
    pub mode: Mode,
}

/// `Policy`: the ordered engine list and the handling around it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, skip_serializing)]
    kind: Ignored,
    #[serde(default, skip_serializing)]
    origin: Ignored,
    #[serde(default, skip_serializing)]
    control_plane: Ignored,
    /// The policy name.
    pub name: String,
    /// Body inspection.
    #[serde(default)]
    pub body: PolicyBody,
    /// The block response.
    #[serde(default)]
    pub block: PolicyBlock,
    /// Engine entries in the order they run.
    pub engines: Vec<PolicyEngine>,
}

/// `EngineConfig`: settings of one engine instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    #[serde(default, skip_serializing)]
    kind: Ignored,
    #[serde(default, skip_serializing)]
    origin: Ignored,
    #[serde(default, skip_serializing)]
    control_plane: Ignored,
    /// The config name.
    pub name: String,
    /// The engine kind.
    pub engine: String,
    /// Engine settings, stored exactly as sent (default `{}`).
    #[serde(default = "empty_object")]
    pub spec: Value,
}

/// `Exception.match.path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMatch {
    /// `exact`, `prefix` or `pattern`.
    pub kind: PathMatchKind,
    /// Starts with `/`.
    pub value: String,
}

/// `Exception.match.path.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMatchKind {
    /// The whole path.
    Exact,
    /// The path's beginning.
    Prefix,
    /// The whole path, `*` matching any run.
    Pattern,
}

/// `Exception.match`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionMatch {
    /// A condition on the decoded path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathMatch>,
    /// The method, compared exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// A field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldRef>,
}

/// `Exception.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionAction {
    /// The configs are not called.
    SkipEngine,
    /// The field is hidden from the configs.
    ExcludeField,
}

/// `Exception`: a scoped exemption (spec 6.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    #[serde(default, skip_serializing)]
    kind: Ignored,
    #[serde(default, skip_serializing)]
    origin: Ignored,
    #[serde(default, skip_serializing)]
    control_plane: Ignored,
    /// The exception name.
    pub name: String,
    /// The Site it applies to.
    pub site: String,
    /// EngineConfig names (C3; spec 6.3 calls the field `engines`).
    pub configs: Vec<String>,
    /// Which requests and fields it matches.
    #[serde(rename = "match")]
    pub matcher: ExceptionMatch,
    /// What it does.
    pub action: ExceptionAction,
    /// Why it exists, for people.
    #[serde(default)]
    pub reason: String,
    /// The event it was derived from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_event: Option<String>,
}

/// Any resource.
#[derive(Debug, Clone, PartialEq)]
pub enum Resource {
    /// A Site.
    Site(Site),
    /// A Policy.
    Policy(Policy),
    /// An EngineConfig.
    EngineConfig(EngineConfig),
    /// An Exception.
    Exception(Exception),
}

/// A problem with one resource: a JSON Pointer into the resource (empty
/// for the whole resource) and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// JSON Pointer relative to the resource, such as `/deadline_ms`.
    pub path: String,
    /// What is wrong.
    pub message: String,
    /// For YAML input, the line in the file when the parser knows it.
    pub line: Option<usize>,
}

impl Issue {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Issue {
            path: path.into(),
            message: message.into(),
            line: None,
        }
    }
}

#[derive(Deserialize)]
struct Probe {
    kind: Option<String>,
}

fn kind_of(kind: Option<String>) -> Result<Kind, Issue> {
    match kind {
        None => Err(Issue::new(
            "/kind",
            "missing key kind (expected Site, Policy, EngineConfig or Exception)",
        )),
        Some(k) => Kind::parse(&k).ok_or_else(|| {
            Issue::new(
                "/kind",
                format!("unknown kind {k:?} (expected Site, Policy, EngineConfig or Exception)"),
            )
        }),
    }
}

impl Resource {
    /// The kind.
    pub fn kind(&self) -> Kind {
        match self {
            Resource::Site(_) => Kind::Site,
            Resource::Policy(_) => Kind::Policy,
            Resource::EngineConfig(_) => Kind::EngineConfig,
            Resource::Exception(_) => Kind::Exception,
        }
    }

    /// The name.
    pub fn name(&self) -> &str {
        match self {
            Resource::Site(r) => &r.name,
            Resource::Policy(r) => &r.name,
            Resource::EngineConfig(r) => &r.name,
            Resource::Exception(r) => &r.name,
        }
    }

    /// Reads a resource from the API's JSON. Unknown keys are an error.
    /// Values are checked by [`validate`](Self::validate), not here.
    pub fn from_json(value: Value) -> Result<Resource, Issue> {
        let kind = match &value {
            Value::Object(m) => match m.get("kind") {
                None => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err(Issue::new("/kind", "kind must be a string")),
            },
            _ => return Err(Issue::new("", "a resource must be an object")),
        };
        fn conv<T: DeserializeOwned>(v: Value) -> Result<T, Issue> {
            parse_error::from_json(v).map_err(|e| Issue::new(e.pointer(), e.problem(false)))
        }
        Ok(match kind_of(kind)? {
            Kind::Site => Resource::Site(conv(value)?),
            Kind::Policy => Resource::Policy(conv(value)?),
            Kind::EngineConfig => Resource::EngineConfig(conv(value)?),
            Kind::Exception => Resource::Exception(conv(value)?),
        })
    }

    /// Reads a resource from one YAML document that starts on file line
    /// `first_line`.
    pub fn from_yaml(text: &str, first_line: usize) -> Result<Resource, Issue> {
        fn conv<T: DeserializeOwned>(text: &str, first_line: usize) -> Result<T, Issue> {
            yaml::from_str(text, first_line).map_err(|e| Issue {
                path: e.pointer(),
                message: e.problem(false),
                line: e.line,
            })
        }
        let probe: Probe = conv(text, first_line)?;
        Ok(match kind_of(probe.kind)? {
            Kind::Site => Resource::Site(conv(text, first_line)?),
            Kind::Policy => Resource::Policy(conv(text, first_line)?),
            Kind::EngineConfig => Resource::EngineConfig(conv(text, first_line)?),
            Kind::Exception => Resource::Exception(conv(text, first_line)?),
        })
    }

    /// The stored form with `kind` and `origin`, as the API shows it.
    pub fn to_json(&self, origin: Origin) -> Value {
        self.to_json_with(origin, None)
    }

    /// [`to_json`](Self::to_json), with `control_plane` beside `origin`
    /// for a delivered resource.
    pub fn to_json_with(&self, origin: Origin, cp: Option<&CpSource>) -> Value {
        let body = match self {
            Resource::Site(r) => serde_json::to_value(r),
            Resource::Policy(r) => serde_json::to_value(r),
            Resource::EngineConfig(r) => serde_json::to_value(r),
            Resource::Exception(r) => serde_json::to_value(r),
        };
        let mut map = match body {
            Ok(Value::Object(m)) => m,
            // Serializing these plain structs cannot fail.
            _ => Map::new(),
        };
        map.insert("kind".into(), self.kind().as_str().into());
        map.insert("origin".into(), origin.as_str().into());
        if let Some(cp) = cp {
            map.insert(
                "control_plane".into(),
                serde_json::json!({"url": cp.url, "config_set": cp.config_set}),
            );
        }
        Value::Object(map)
    }

    /// Checks the values of this resource alone (names, ranges, formats).
    /// References to other resources are checked with the whole set.
    pub fn validate(&self) -> Vec<Issue> {
        let mut issues = Vec::new();
        fn label_issue(path: &str, v: &str, what: &str) -> Option<Issue> {
            (!is_label(v)).then(|| {
                Issue::new(
                    path,
                    format!(
                        "{what} {v:?} is not an RFC 1123 label (lowercase letters, digits and -, at most 63)"
                    ),
                )
            })
        }
        let label = |issues: &mut Vec<Issue>, path: &str, v: &str, what: &str| {
            issues.extend(label_issue(path, v, what));
        };
        label(&mut issues, "/name", self.name(), "name");
        match self {
            Resource::Site(s) => {
                label(&mut issues, "/policy", &s.policy, "policy");
                if !(1..=1000).contains(&s.deadline_ms) {
                    issues.push(Issue::new(
                        "/deadline_ms",
                        format!("deadline_ms {} must be from 1 to 1000", s.deadline_ms),
                    ));
                }
            }
            Resource::Policy(p) => {
                for (i, e) in p.engines.iter().enumerate() {
                    label(
                        &mut issues,
                        &format!("/engines/{i}/config"),
                        &e.config,
                        "config",
                    );
                }
                if !(1..=MAX_BODY_BYTES).contains(&p.body.max_bytes) {
                    issues.push(Issue::new(
                        "/body/max_bytes",
                        format!(
                            "body.max_bytes {} must be from 1 to {MAX_BODY_BYTES} (16 MiB); use inspect: false to turn body inspection off",
                            p.body.max_bytes
                        ),
                    ));
                }
                let st = p.block.status;
                if !(400..=599).contains(&st) || st == 444 {
                    issues.push(Issue::new(
                        "/block/status",
                        format!("block.status {st} must be from 400 to 599 and not 444"),
                    ));
                }
                for (i, e) in p.engines.iter().enumerate() {
                    if p.engines[..i].iter().any(|o| o.config == e.config) {
                        issues.push(Issue::new(
                            format!("/engines/{i}/config"),
                            format!("config {:?} appears more than once", e.config),
                        ));
                    }
                }
            }
            Resource::EngineConfig(c) => {
                if !is_valid_engine_kind(&c.engine) {
                    issues.push(Issue::new(
                        "/engine",
                        format!("engine {:?} is not a valid engine kind", c.engine),
                    ));
                }
                if !c.spec.is_object() {
                    issues.push(Issue::new("/spec", "spec must be an object"));
                }
            }
            Resource::Exception(x) => {
                label(&mut issues, "/site", &x.site, "site");
                if x.configs.is_empty() {
                    issues.push(Issue::new(
                        "/configs",
                        "configs must name at least one EngineConfig",
                    ));
                }
                for (i, c) in x.configs.iter().enumerate() {
                    label(&mut issues, &format!("/configs/{i}"), c, "config");
                    if x.configs[..i].contains(c) {
                        issues.push(Issue::new(
                            format!("/configs/{i}"),
                            format!("config {c:?} appears more than once"),
                        ));
                    }
                }
                let m = &x.matcher;
                if m.path.is_none() && m.method.is_none() && m.field.is_none() {
                    issues.push(Issue::new(
                        "/match",
                        "match needs at least one of path, method and field",
                    ));
                }
                if m.method.as_ref().is_some_and(|s| {
                    !(1..=16).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_uppercase())
                }) {
                    issues.push(Issue::new(
                        "/match/method",
                        "match.method must be 1 to 16 uppercase letters, such as POST",
                    ));
                }
                if let Some(p) = &m.path
                    && (!p.value.starts_with('/') || p.value.len() > MAX_PATH_MATCH_BYTES)
                {
                    issues.push(Issue::new(
                        "/match/path/value",
                        "match.path.value must start with / and be at most 2048 bytes",
                    ));
                }
                if m.field.is_none() && x.action == ExceptionAction::ExcludeField {
                    issues.push(Issue::new(
                        "/action",
                        "an exception without match.field must use action skip_engine",
                    ));
                }
                if m.field.is_some() && x.action == ExceptionAction::SkipEngine {
                    issues.push(Issue::new(
                        "/match/field",
                        shrike_core::pipeline::SKIP_ENGINE_WITH_FIELD,
                    ));
                }
                if x.reason.len() > MAX_REASON_BYTES {
                    issues.push(Issue::new("/reason", "reason is longer than 1024 bytes"));
                }
                if let Some(id) = &x.source_event {
                    let canonical = id
                        .parse::<TransactionId>()
                        .is_ok_and(|t| t.to_string() == *id);
                    if !canonical {
                        issues.push(Issue::new(
                            "/source_event",
                            "source_event must be a ULID in canonical upper-case form",
                        ));
                    }
                }
            }
        }
        issues
    }

    /// The resources this one references, as `(kind, name, path)`.
    pub fn references(&self) -> Vec<(Kind, &str, String)> {
        match self {
            Resource::Site(s) => vec![(Kind::Policy, s.policy.as_str(), "/policy".into())],
            Resource::Policy(p) => p
                .engines
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    (
                        Kind::EngineConfig,
                        e.config.as_str(),
                        format!("/engines/{i}/config"),
                    )
                })
                .collect(),
            Resource::EngineConfig(_) => Vec::new(),
            Resource::Exception(x) => {
                std::iter::once((Kind::Site, x.site.as_str(), "/site".into()))
                    .chain(
                        x.configs.iter().enumerate().map(|(i, c)| {
                            (Kind::EngineConfig, c.as_str(), format!("/configs/{i}"))
                        }),
                    )
                    .collect()
            }
        }
    }
}

/// The resources a fresh installation starts with (spec 6.3 rule 5),
/// seeded as api-origin resources at start (issues #46, #63 M4, C3).
pub const DEFAULTS_YAML: &str = include_str!("defaults.yaml");

/// [`DEFAULTS_YAML`] parsed.
pub fn defaults() -> Vec<Resource> {
    yaml::split_documents(DEFAULTS_YAML)
        .into_iter()
        .filter_map(|d| Resource::from_yaml(d.text, d.first_line).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_parse_and_validate() {
        let d = defaults();
        assert_eq!(d.len(), 4);
        for r in &d {
            assert!(r.validate().is_empty(), "{r:?}");
        }
        assert_eq!(
            d[0].to_json(Origin::Api),
            json!({"kind": "EngineConfig", "name": "ml-default", "origin": "api", "engine": "ml",
                   "spec": {"model": "builtin:general", "sensitivity": "medium"}})
        );
        assert_eq!(
            d[1].to_json(Origin::Api),
            json!({"kind": "EngineConfig", "name": "rules-default", "origin": "api",
                   "engine": "rules", "spec": {}})
        );
        assert_eq!(
            d[2].to_json(Origin::Api),
            json!({"kind": "Policy", "name": "default", "origin": "api",
                   "body": {"inspect": true, "max_bytes": 131072}, "block": {"status": 403},
                   "engines": [{"config": "ml-default", "mode": "detect"},
                               {"config": "rules-default", "mode": "detect"}]})
        );
        assert_eq!(
            d[3].to_json(Origin::Api),
            json!({"kind": "Site", "name": "default", "origin": "api", "policy": "default",
                   "fail_mode": "open", "deadline_ms": 20})
        );
    }

    #[test]
    fn json_round_trip_fills_defaults_and_ignores_origin() {
        let r = Resource::from_json(
            json!({"kind": "Site", "name": "shop", "policy": "p", "origin": "file"}),
        )
        .unwrap();
        assert_eq!(
            r.to_json(Origin::Api),
            json!({"kind": "Site", "name": "shop", "origin": "api", "policy": "p",
                   "fail_mode": "open", "deadline_ms": 20})
        );
        let back = Resource::from_json(r.to_json(Origin::Api)).unwrap();
        assert_eq!(back, r);
        let e =
            Resource::from_json(json!({"kind": "Site", "name": "a", "policy": "p", "polcy": 1}))
                .unwrap_err();
        assert_eq!(
            (e.path.as_str(), e.message.as_str()),
            ("/polcy", "unknown key (did you mean policy?)")
        );
        assert!(Resource::from_json(json!({"name": "a"})).is_err());
        assert!(Resource::from_json(json!({"kind": "Rule", "name": "a"})).is_err());
    }

    #[test]
    fn yaml_mode_off_and_lines() {
        let r = Resource::from_yaml(
            "kind: Policy\nname: p\nengines:\n  - {config: a, mode: off}\n",
            1,
        )
        .unwrap();
        let Resource::Policy(p) = r else { panic!() };
        assert_eq!(p.engines[0].mode, Mode::Off);
        let e = Resource::from_yaml("kind: Site\nname: s\npolicy: p\nfail: open\n", 7).unwrap_err();
        assert_eq!(e.line, Some(10));
        // Parse errors name the pointer, the value and the allowed values
        // (X7 M5); the API returns the same path and message in a 422.
        let e = Resource::from_yaml(
            "kind: Policy\nname: p\nengines:\n  - config: a\n    mode: detct\n",
            1,
        )
        .unwrap_err();
        assert_eq!(
            (e.path.as_str(), e.message.as_str(), e.line),
            (
                "/engines/0/mode",
                "\"detct\" is not one of: off, detect, block (did you mean detect?)",
                Some(5)
            )
        );
        let e = Resource::from_yaml("kind: Site\nname: s\npolicy: p\ndeadline_ms: soon\n", 1)
            .unwrap_err();
        assert_eq!(
            (e.path.as_str(), e.message.as_str()),
            ("/deadline_ms", "\"soon\" must be a whole number")
        );
        let e = Resource::from_yaml("kind: Site\nname: s\n", 1).unwrap_err();
        assert_eq!(
            (e.path.as_str(), e.message.as_str()),
            ("/policy", "missing key")
        );
        // A numeric-looking name stays a string.
        let r = Resource::from_yaml("kind: Site\nname: 123\npolicy: p\n", 1).unwrap();
        assert_eq!(r.name(), "123");
    }

    #[test]
    fn validation() {
        let bad = |v: Value| Resource::from_json(v).unwrap().validate();
        let i = bad(json!({"kind": "Site", "name": "A", "policy": "p", "deadline_ms": 0}));
        assert_eq!(i.len(), 2);
        let i = bad(
            json!({"kind": "Policy", "name": "p", "block": {"status": 444},
                           "body": {"max_bytes": 16777217},
                           "engines": [{"config": "a", "mode": "detect"}, {"config": "a", "mode": "block"}]}),
        );
        let paths: Vec<&str> = i.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/body/max_bytes", "/block/status", "/engines/1/config"]
        );
        let i = bad(json!({"kind": "EngineConfig", "name": "c", "engine": "No", "spec": []}));
        assert_eq!(i.len(), 2);
        let i = bad(
            json!({"kind": "Exception", "name": "x", "site": "s", "configs": [],
                           "match": {"method": "post"}, "action": "exclude_field",
                           "source_event": "01jf3q8z6v2k9x4t7r5n1m0b8c"}),
        );
        let paths: Vec<&str> = i.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/configs", "/match/method", "/action", "/source_event"]
        );
        let ok = bad(
            json!({"kind": "Exception", "name": "x", "site": "s", "configs": ["c"],
                            "match": {"path": {"kind": "prefix", "value": "/health/"}, "method": "GET",
                                      "field": {"kind": "query", "name": "q"}},
                            "action": "exclude_field", "source_event": "01JF3Q8Z6V2K9X4T7R5N1M0B8C"}),
        );
        assert!(ok.is_empty(), "{ok:?}");
        // skip_engine with a field condition is rejected (issue #57), also
        // when a path or method condition is given.
        for m in [
            json!({"field": {"kind": "query", "name": "debug"}}),
            json!({"path": {"kind": "prefix", "value": "/api/"}, "method": "POST",
                   "field": {"kind": "query", "name": "debug"}}),
        ] {
            let i = bad(
                json!({"kind": "Exception", "name": "x", "site": "s", "configs": ["c"],
                               "match": m, "action": "skip_engine"}),
            );
            let paths: Vec<&str> = i.iter().map(|i| i.path.as_str()).collect();
            assert_eq!(paths, ["/match/field"]);
            // The key is the path; the message does not repeat it.
            assert_eq!(i[0].message, shrike_core::pipeline::SKIP_ENGINE_WITH_FIELD);
            assert!(
                i[0].message
                    .starts_with("is not allowed with action skip_engine")
            );
        }
        let ok = bad(
            json!({"kind": "Exception", "name": "x", "site": "s", "configs": ["c"],
                            "match": {"path": {"kind": "prefix", "value": "/api/"}, "method": "POST"},
                            "action": "skip_engine"}),
        );
        assert!(ok.is_empty(), "{ok:?}");
    }
}
