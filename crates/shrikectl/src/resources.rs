//! `sites`, `policies`, `engine-configs`, `exceptions`: `list`, `show`,
//! `delete`, and `policies set-mode` (design sections 3, 6 and 7).

use std::io::Write;

use clap::{Subcommand, ValueEnum};
use serde_json::Value;
use shrike_admin_client::types::{self, EngineModePatch, Mode};
use shrike_admin_client::*;

use crate::Output;
use crate::api::{Api, Body};
use crate::problem::{ClientProblem, Failure};
use crate::redact::Rule;
use crate::write::{self, Plan, Prompt, Undo, WriteFlags};

/// The verbs every resource noun has.
#[derive(Debug, Subcommand)]
pub enum ResourceCommand {
    /// List one page, with each resource's ORIGIN (file, api or control_plane).
    List {
        /// The most items on the page.
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
        /// The page to read, from a previous page's next_cursor.
        #[arg(long, value_name = "C")]
        cursor: Option<String>,
    },
    /// Print one resource as YAML, the schema of a resource file (edit it,
    /// then: shrikectl apply -f).
    Show {
        /// The resource's name.
        name: String,
    },
    /// Delete an api-origin resource.
    Delete {
        /// The resource's name.
        name: String,
        #[command(flatten)]
        write: WriteFlags,
    },
}

/// `policies`: the common verbs and `set-mode`.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    #[command(flatten)]
    Common(ResourceCommand),
    /// Switch one engine entry of a policy between off, detect and block
    /// (PATCH /v1/policies/{P}/engines/{C}).
    SetMode {
        /// The new mode.
        mode: ModeArg,
        /// The policy; default: `default`.
        #[arg(long, value_name = "P", default_value = "default")]
        policy: String,
        /// The engine entry (EngineConfig name); default: the policy's only
        /// entry.
        #[arg(long, value_name = "C")]
        config: Option<String>,
        #[command(flatten)]
        write: WriteFlags,
    },
}

/// A mode on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// The engine is not called.
    Off,
    /// The engine decides, the decision is recorded, nothing is blocked.
    Detect,
    /// The engine's block decisions are enforced.
    Block,
}

impl ModeArg {
    fn api(self) -> Mode {
        match self {
            Self::Off => Mode::Off,
            Self::Detect => Mode::Detect,
            Self::Block => Mode::Block,
        }
    }
}

/// The four resource kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `Site`.
    Site,
    /// `Policy`.
    Policy,
    /// `EngineConfig`.
    EngineConfig,
    /// `Exception`.
    Exception,
}

impl Kind {
    fn noun(self) -> &'static str {
        match self {
            Kind::Site => "sites",
            Kind::Policy => "policies",
            Kind::EngineConfig => "engine-configs",
            Kind::Exception => "exceptions",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Site => "Site",
            Kind::Policy => "Policy",
            Kind::EngineConfig => "EngineConfig",
            Kind::Exception => "Exception",
        }
    }

    fn rule(self) -> &'static Rule {
        match self {
            Kind::Site => &SITE,
            Kind::Policy => &POLICY,
            Kind::EngineConfig => &ENGINE_CONFIG,
            Kind::Exception => &EXCEPTION,
        }
    }

    fn list_rule(self) -> &'static Rule {
        match self {
            Kind::Site => &SITE_LIST,
            Kind::Policy => &POLICY_LIST,
            Kind::EngineConfig => &ENGINE_CONFIG_LIST,
            Kind::Exception => &EXCEPTION_LIST,
        }
    }

    /// Deleting it can reduce protection (section 6): a site's traffic
    /// loses its policy; an engine config leaves the policies that ran it.
    fn delete_asks(self) -> bool {
        matches!(self, Kind::Site | Kind::EngineConfig)
    }
}

// --- Redaction (decision 0013) ---------------------------------------------
//
// Sites, policies and engine-config names, modes and limits are the WAF's
// own configuration and are shown. Placeholders replace what can hold
// request data or free text: an exception's path, method and field name
// (they are derived from events by labelling), its `reason`, an engine
// config's `spec` (engine-specific, may hold paths or rules).

/// `control_plane` of a delivered resource (and of a `read-only`
/// problem): the config set name. The url is left out, as in `status`.
pub const CONTROL_PLANE_SOURCE: Rule = Rule::Object(&[("config_set", Rule::Scalar)]);

/// `Site`.
pub static SITE: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Scalar),
    ("origin", Rule::Scalar),
    ("control_plane", CONTROL_PLANE_SOURCE),
    ("policy", Rule::Scalar),
    ("fail_mode", Rule::Scalar),
    ("deadline_ms", Rule::Scalar),
]);

const POLICY_BODY: Rule = Rule::Object(&[("inspect", Rule::Scalar), ("max_bytes", Rule::Scalar)]);
const POLICY_BLOCK: Rule = Rule::Object(&[("status", Rule::Scalar)]);
const POLICY_ENGINES: Rule = Rule::Array(&Rule::Object(&[
    ("config", Rule::Scalar),
    ("mode", Rule::Scalar),
]));

/// `Policy`.
pub static POLICY: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Scalar),
    ("origin", Rule::Scalar),
    ("control_plane", CONTROL_PLANE_SOURCE),
    ("body", POLICY_BODY),
    ("block", POLICY_BLOCK),
    ("engines", POLICY_ENGINES),
]);

/// `EngineConfig`.
pub static ENGINE_CONFIG: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Scalar),
    ("origin", Rule::Scalar),
    ("control_plane", CONTROL_PLANE_SOURCE),
    ("engine", Rule::Scalar),
    ("spec", Rule::Placeholder("{spec}")),
]);

const EXCEPTION_MATCH: Rule = Rule::Object(&[
    (
        "path",
        Rule::Object(&[
            ("kind", Rule::Scalar),
            ("value", Rule::Placeholder("{path}")),
        ]),
    ),
    ("method", Rule::Placeholder("{method}")),
    (
        "field",
        Rule::Object(&[
            ("kind", Rule::Scalar),
            ("name", Rule::Placeholder("{name}")),
            ("name_base64", Rule::Placeholder("{name}")),
        ]),
    ),
]);

/// `Exception`.
pub static EXCEPTION: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Name),
    ("origin", Rule::Scalar),
    ("control_plane", CONTROL_PLANE_SOURCE),
    ("site", Rule::Scalar),
    ("configs", Rule::Array(&Rule::Scalar)),
    ("match", EXCEPTION_MATCH),
    ("action", Rule::Scalar),
    ("reason", Rule::Placeholder("{text}")),
    ("source_event", Rule::Scalar),
]);

/// Any of the four kinds (a revision's snapshot): the union of their
/// rules, which share no field name with different meanings.
pub static RESOURCE: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Name),
    ("origin", Rule::Scalar),
    ("control_plane", CONTROL_PLANE_SOURCE),
    ("policy", Rule::Scalar),
    ("fail_mode", Rule::Scalar),
    ("deadline_ms", Rule::Scalar),
    ("body", POLICY_BODY),
    ("block", POLICY_BLOCK),
    ("engines", POLICY_ENGINES),
    ("engine", Rule::Scalar),
    ("spec", Rule::Placeholder("{spec}")),
    ("site", Rule::Scalar),
    ("configs", Rule::Array(&Rule::Scalar)),
    ("match", EXCEPTION_MATCH),
    ("action", Rule::Scalar),
    ("reason", Rule::Placeholder("{text}")),
    ("source_event", Rule::Scalar),
]);

static SITE_LIST: Rule =
    Rule::Object(&[("items", Rule::Array(&SITE)), ("next_cursor", Rule::Scalar)]);
static POLICY_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&POLICY)),
    ("next_cursor", Rule::Scalar),
]);
static ENGINE_CONFIG_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&ENGINE_CONFIG)),
    ("next_cursor", Rule::Scalar),
]);
static EXCEPTION_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&EXCEPTION)),
    ("next_cursor", Rule::Scalar),
]);

// --- Commands ----------------------------------------------------------------

/// A response as JSON, whatever its generated type.
struct Raw {
    value: Value,
    raw: Vec<u8>,
    etag: Option<String>,
}

fn raw<T>(b: Body<T>) -> Raw {
    Raw {
        value: serde_json::from_slice(&b.raw).unwrap_or(Value::Null),
        raw: b.raw,
        etag: b.etag,
    }
}

fn list_call(
    api: &Api,
    kind: Kind,
    cursor: Option<String>,
    limit: Option<u64>,
) -> Result<Raw, Failure> {
    Ok(match kind {
        Kind::Site => raw(api.call(|c| c.list_sites(&ListSitesParams { cursor, limit }))?),
        Kind::Policy => raw(api.call(|c| c.list_policies(&ListPoliciesParams { cursor, limit }))?),
        Kind::EngineConfig => {
            raw(api.call(|c| c.list_engine_configs(&ListEngineConfigsParams { cursor, limit }))?)
        }
        Kind::Exception => {
            raw(api.call(|c| c.list_exceptions(&ListExceptionsParams { cursor, limit }))?)
        }
    })
}

fn get_call(api: &Api, kind: Kind, name: &str) -> Result<Raw, Failure> {
    Ok(match kind {
        Kind::Site => raw(api.call(|c| c.get_site(name))?),
        Kind::Policy => raw(api.call(|c| c.get_policy(name))?),
        Kind::EngineConfig => raw(api.call(|c| c.get_engine_config(name))?),
        Kind::Exception => raw(api.call(|c| c.get_exception(name))?),
    })
}

fn delete_call(
    api: &Api,
    kind: Kind,
    name: &str,
    if_match: Option<String>,
    dry_run: bool,
) -> Result<Body<types::WriteResult>, Failure> {
    let dry_run = Some(dry_run);
    match kind {
        Kind::Site => api.call(|c| c.delete_site(name, &DeleteSiteParams { if_match, dry_run })),
        Kind::Policy => {
            api.call(|c| c.delete_policy(name, &DeletePolicyParams { if_match, dry_run }))
        }
        Kind::EngineConfig => api.call(|c| {
            c.delete_engine_config(name, &DeleteEngineConfigParams { if_match, dry_run })
        }),
        Kind::Exception => {
            api.call(|c| c.delete_exception(name, &DeleteExceptionParams { if_match, dry_run }))
        }
    }
}

/// Runs `<noun> list|show|delete`.
pub fn run(
    api: &Api,
    kind: Kind,
    cmd: &ResourceCommand,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    match cmd {
        ResourceCommand::List { limit, cursor } => {
            let page = list_call(api, kind, cursor.clone(), *limit)?;
            crate::emit(out, mode, &page.raw, kind.list_rule(), || {
                render_list(kind, &page.value, *limit)
            })?;
            Ok(())
        }
        ResourceCommand::Show { name } => {
            let r = get_call(api, kind, name)?;
            crate::emit(out, mode, &r.raw, kind.rule(), || {
                crate::yaml::resource(&r.value)
            })?;
            Ok(())
        }
        ResourceCommand::Delete { name, write } => {
            let current = get_call(api, kind, name)?;
            let send = |dry: bool| delete_call(api, kind, name, current.etag.clone(), dry);
            let plan = Plan {
                flags: *write,
                question: kind.delete_asks().then(|| {
                    format!(
                        "Delete {} \"{name}\"? This can reduce protection.",
                        kind.name()
                    )
                }),
                intro: String::new(),
                undo: Undo::Rollback,
                send: &send,
            };
            write::run(plan, mode, out, prompt)
        }
    }
}

/// The ORIGIN column: `file`, `api`, or `control_plane (<config set>)`.
fn origin(v: &Value) -> String {
    match v["control_plane"]["config_set"].as_str() {
        Some(set) => format!("{} ({})", s(v, "origin"), crate::events::clean(set)),
        None => s(v, "origin"),
    }
}

fn s(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(other) => other.to_string(),
    }
}

/// Aligned columns; the last one is not padded.
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for row in rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let n = cells.len();
        let mut l = String::new();
        for (i, c) in cells.into_iter().enumerate() {
            if i + 1 == n {
                l.push_str(c);
            } else {
                l.push_str(&format!("{c:<w$}  ", w = widths[i]));
            }
        }
        l.trim_end().to_owned() + "\n"
    };
    let mut text = line(header.to_vec());
    for row in rows {
        text.push_str(&line(row.iter().map(String::as_str).collect()));
    }
    text
}

/// The `more:` line of a page that is not the last.
pub fn more(page: &Value, command: &str, limit: Option<u64>) -> String {
    match page.get("next_cursor").and_then(Value::as_str) {
        Some(next) => {
            let limit = limit.map(|l| format!(" --limit {l}")).unwrap_or_default();
            format!("more: shrikectl {command}{limit} --cursor {next}\n")
        }
        None => String::new(),
    }
}

fn render_list(kind: Kind, page: &Value, limit: Option<u64>) -> String {
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (header, rows): (&[&str], Vec<Vec<String>>) = match kind {
        Kind::Site => (
            &["NAME", "ORIGIN", "POLICY", "FAIL_MODE", "DEADLINE_MS"],
            items
                .iter()
                .map(|i| {
                    vec![
                        s(i, "name"),
                        origin(i),
                        s(i, "policy"),
                        s(i, "fail_mode"),
                        s(i, "deadline_ms"),
                    ]
                })
                .collect(),
        ),
        Kind::Policy => (
            &["NAME", "ORIGIN", "ENGINES"],
            items
                .iter()
                .map(|i| {
                    let engines: Vec<String> = i
                        .get("engines")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|e| format!("{} {}", s(e, "config"), s(e, "mode")))
                                .collect()
                        })
                        .unwrap_or_default();
                    let engines = if engines.is_empty() {
                        "-".into()
                    } else {
                        engines.join(", ")
                    };
                    vec![s(i, "name"), origin(i), engines]
                })
                .collect(),
        ),
        Kind::EngineConfig => (
            &["NAME", "ORIGIN", "ENGINE"],
            items
                .iter()
                .map(|i| vec![s(i, "name"), origin(i), s(i, "engine")])
                .collect(),
        ),
        Kind::Exception => (
            &["NAME", "ORIGIN", "SITE", "ACTION", "CONFIGS"],
            items
                .iter()
                .map(|i| {
                    let configs: Vec<&str> = i
                        .get("configs")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    vec![
                        s(i, "name"),
                        origin(i),
                        s(i, "site"),
                        s(i, "action"),
                        configs.join(","),
                    ]
                })
                .collect(),
        ),
    };
    let mut text = table(header, &rows);
    text.push_str(&more(page, &format!("{} list", kind.noun()), limit));
    text
}

// --- set-mode ----------------------------------------------------------------

fn rank(m: Mode) -> u8 {
    match m {
        Mode::Off => 0,
        Mode::Detect => 1,
        Mode::Block => 2,
    }
}

/// Runs `policies set-mode`.
#[allow(clippy::too_many_arguments)]
pub fn set_mode(
    api: &Api,
    target: ModeArg,
    policy: &str,
    config: Option<&str>,
    flags: WriteFlags,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    let current = api.call(|c| c.get_policy(policy))?;
    let entries = &current.value.engines;
    let names: Vec<&str> = entries.iter().map(|e| e.config.as_str()).collect();
    let config = match (config, names.as_slice()) {
        (Some(c), _) => c.to_owned(),
        (None, [one]) => (*one).to_owned(),
        (None, []) => {
            return Err(Failure::client(
                ClientProblem::UsageError,
                format!("Policy \"{policy}\" has no engines; add one with shrikectl apply -f"),
            ));
        }
        (None, many) => {
            return Err(Failure::usage(format!(
                "Policy \"{policy}\" has {} engines ({}); name one with --config",
                many.len(),
                many.join(", ")
            )));
        }
    };
    let new = target.api();
    let old = entries
        .iter()
        .find(|e| e.config.as_str() == config)
        .map(|e| e.mode);
    let mut intro = match old {
        Some(old) if old == new => format!("Policy {policy}, config {config}: already {new}\n"),
        Some(old) => format!("Policy {policy}, config {config}: {old} -> {new}\n"),
        // The daemon answers 404 with the entries.
        None => String::new(),
    };
    let changes = old.is_some_and(|o| o != new);
    if changes && new == Mode::Block && mode == Output::Human {
        intro.push('\n');
        intro.push_str(&preflight(api, &config));
        intro.push('\n');
    }
    let question = match old {
        Some(old) if rank(new) < rank(old) => {
            Some(format!("Switch to {new}? This reduces protection."))
        }
        _ => Some(format!("Switch to {new}?")),
    };
    let etag = current.etag.clone();
    let body = EngineModePatch { mode: new };
    let send = |dry: bool| {
        api.call(|c| {
            c.patch_policy_engine_mode(
                policy,
                &config,
                &body,
                &PatchPolicyEngineModeParams {
                    if_match: etag.clone(),
                    dry_run: Some(dry),
                },
            )
        })
    };
    let plan = Plan {
        flags,
        question,
        intro,
        undo: Undo::Rollback,
        send: &send,
    };
    write::run(plan, mode, out, prompt)
}

fn unavailable(f: &Failure) -> String {
    let why = f
        .problem
        .get("detail")
        .and_then(Value::as_str)
        .unwrap_or(&f.message);
    format!("Preflight not available: {why}\n")
}

/// What the switch to block would have done, as far as the API can say
/// today. The would-block filter, `path,field` grouping and distinct
/// clients of design section 9 are issue #176; until then this shows the
/// detections the engine made on requests that were allowed, by reason,
/// over 7 days: an upper bound of what block would have stopped.
fn preflight(api: &Api, config: &str) -> String {
    let engine = match api.call(|c| c.get_engine_config(config)) {
        Ok(b) => b.value.engine.as_str().to_owned(),
        Err(f) => return unavailable(&f),
    };
    let params = GetEventSummaryParams {
        since: Some("7d".into()),
        action: Some(types::Action::Allow),
        engine: Some(engine.clone()),
        limit: Some(10),
        ..GetEventSummaryParams::default()
    };
    let report = match api.call(|c| c.get_event_summary("reason", &params)) {
        Ok(b) => b.value,
        Err(f) => return unavailable(&f),
    };
    let groups: Vec<(String, u64)> = report
        .groups
        .iter()
        .filter_map(|g| {
            let key = g.key.as_deref().filter(|k| !k.is_empty())?;
            Some((key.to_owned(), g.count))
        })
        .collect();
    let detected: u64 = groups.iter().map(|(_, n)| n).sum();
    let mut text = format!(
        "In the last 7 days, {detected} allowed requests had a detection (engine {engine}, any \
         config of it).\n"
    );
    if !groups.is_empty() {
        let rows: Vec<Vec<String>> = groups
            .iter()
            .map(|(k, n)| vec![format!("  {k}"), n.to_string()])
            .collect();
        text.push_str(&table(&["  REASON", "EVENTS"], &rows));
    }
    text.push_str(
        "Not every detection is a block: the exact would-block count waits for the API's \
         would_block filter (issue #176).\n",
    );
    if detected > 0 {
        text.push_str("Label any legitimate one first: shrikectl events label <id> legit\n");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::document;
    use serde_json::json;

    #[test]
    fn exceptions_lose_paths_field_names_methods_and_reasons() {
        let x = json!({
            "kind": "Exception", "name": "x1", "origin": "api", "site": "default",
            "configs": ["ml-default"],
            "match": {"path": {"kind": "prefix", "value": "/CANARY-1/"},
                      "method": "CANARYM",
                      "field": {"kind": "query", "name": "CANARY-2"}},
            "action": "exclude_field", "reason": "CANARY-3",
            "source_event": "01JDZ3K7Q4R8S6T2V9W5X1Y0AB", "future": "CANARY-4"
        });
        let b64 = json!({"kind": "Exception", "match": {"field": {"kind": "json", "name_base64": "Q0FOQVJZ"}}});
        for rule in [&EXCEPTION, &RESOURCE] {
            let r = document(&x, rule);
            assert!(!r.to_string().contains("CANARY"), "{r}");
            assert_eq!(
                r["match"]["path"],
                json!({"kind": "prefix", "value": "{path}"})
            );
            assert_eq!(
                r["match"]["field"],
                json!({"kind": "query", "name": "{name}"})
            );
            assert_eq!(r["configs"], json!(["ml-default"]));
            assert!(!document(&b64, rule).to_string().contains("Q0FOQVJZ"));
        }
        let list = document(&json!({"items": [x], "next_cursor": null}), &EXCEPTION_LIST);
        assert!(!list.to_string().contains("CANARY"), "{list}");
    }

    #[test]
    fn engine_config_spec_is_a_placeholder_and_policies_are_whole() {
        let e = json!({"kind": "EngineConfig", "name": "c", "engine": "ml",
                       "spec": {"rules": "/CANARY"}});
        assert_eq!(document(&e, &ENGINE_CONFIG)["spec"], "{spec}");
        let p = json!({"kind": "Policy", "name": "default", "origin": "file",
            "body": {"inspect": true, "max_bytes": 1}, "block": {"status": 403},
            "engines": [{"config": "c", "mode": "block"}]});
        let mut want = p.clone();
        want["redacted"] = json!(true);
        assert_eq!(document(&p, &POLICY), want);
    }

    #[test]
    fn list_has_an_origin_column_and_a_next_page() {
        let page = json!({"items": [
            {"kind": "Policy", "name": "default", "origin": "api",
             "engines": [{"config": "ml-default", "mode": "detect"}, {"config": "crs", "mode": "block"}]},
            {"kind": "Policy", "name": "edge", "origin": "file", "engines": []}
        ], "next_cursor": "abc"});
        assert_eq!(
            render_list(Kind::Policy, &page, Some(2)),
            "NAME     ORIGIN  ENGINES\n\
             default  api     ml-default detect, crs block\n\
             edge     file    -\n\
             more: shrikectl policies list --limit 2 --cursor abc\n"
        );
    }

    fn delivered() -> Value {
        json!({"kind": "Policy", "name": "edge", "origin": "control_plane",
               "control_plane": {"url": "https://CANARY-url.example", "config_set": "edge-set",
                                 "future": "CANARY-future"},
               "body": {"inspect": true, "max_bytes": 1}, "block": {"status": 403},
               "engines": []})
    }

    #[test]
    fn delivered_resources_keep_the_config_set_not_the_url() {
        for rule in [&SITE, &POLICY, &ENGINE_CONFIG, &EXCEPTION, &RESOURCE] {
            let r = document(&delivered(), rule);
            assert!(!r.to_string().contains("CANARY"), "{r}");
            assert_eq!(r["origin"], "control_plane");
            assert_eq!(r["control_plane"], json!({"config_set": "edge-set"}));
        }
        let p = json!({"type": "urn:shrike:problem:read-only", "title": "T", "status": 409,
            "detail": "Policy \"edge\" is managed by the control plane https://CANARY-url.example",
            "control_plane": {"url": "https://CANARY-url.example", "config_set": "edge-set"}});
        let r = crate::redact::problem(&p);
        assert!(!r.to_string().contains("CANARY"), "{r}");
        assert_eq!(r["control_plane"], json!({"config_set": "edge-set"}));
    }

    #[test]
    fn list_and_show_name_the_config_set_of_a_delivered_resource() {
        let page = json!({"items": [delivered()], "next_cursor": null});
        assert_eq!(
            render_list(Kind::Policy, &page, None),
            "NAME  ORIGIN                    ENGINES\n\
             edge  control_plane (edge-set)  -\n"
        );
        let text = crate::yaml::resource(&delivered());
        assert!(
            text.starts_with(
                "# origin: control_plane\n\
                 # config set edge-set of the control plane https://CANARY-url.example: change it there\n\
                 kind: Policy\nname: edge\n"
            ),
            "{text}"
        );
        assert!(!text.contains("config_set:"), "{text}");
    }

    // --- If-Match on set-mode and delete (fake transport) -----------------

    use crate::api::fake;
    use shrike_admin_client::{RawResponse, Request};

    struct No;
    impl Prompt for No {
        fn ask(&mut self, _: &str) -> Option<bool> {
            None
        }
    }

    fn policy() -> Value {
        json!({"kind": "Policy", "name": "default", "origin": "api",
               "body": {"inspect": true, "max_bytes": 1}, "block": {"status": 403},
               "engines": [{"config": "e", "mode": "detect"}]})
    }

    fn written(rev: u64, dry: bool) -> RawResponse {
        fake::json(
            200,
            None,
            json!({"revision": rev, "dry_run": dry,
                   "changes": [{"kind": "Policy", "name": "default", "operation": "updated"}]}),
        )
    }

    /// GET answers the policy with ETag `"e1"`; a dry run answers a
    /// change; the write answers `write_status`.
    fn daemon(write_status: u16) -> impl Fn(&Request) -> RawResponse {
        move |r: &Request| match r.method {
            "GET" => fake::json(200, Some("\"e1\""), policy()),
            _ if r.path.contains("dry_run=true") => written(1, true),
            _ if write_status == 412 => fake::json(
                412,
                None,
                json!({"type": "urn:shrike:problem:precondition-failed", "title": "T",
                       "status": 412, "detail": "the resource changed"}),
            ),
            _ => written(2, false),
        }
    }

    fn set_mode_block(api: &Api, out: &mut Vec<u8>) -> Result<(), Failure> {
        let flags = WriteFlags {
            dry_run: false,
            yes: true,
        };
        set_mode(
            api,
            ModeArg::Block,
            "default",
            None,
            flags,
            Output::Json,
            out,
            &mut No,
        )
    }

    fn delete_policy(api: &Api, out: &mut Vec<u8>) -> Result<(), Failure> {
        let cmd = ResourceCommand::Delete {
            name: "default".into(),
            write: WriteFlags {
                dry_run: false,
                yes: true,
            },
        };
        run(api, Kind::Policy, &cmd, Output::Json, out, &mut No)
    }

    type Command = fn(&Api, &mut Vec<u8>) -> Result<(), Failure>;

    #[test]
    fn set_mode_and_delete_send_if_match_from_the_read() {
        for (name, command) in [
            ("set-mode", set_mode_block as Command),
            ("delete", delete_policy),
        ] {
            let (api, log) = fake::api(daemon(200));
            let mut out = Vec::new();
            command(&api, &mut out).unwrap_or_else(|f| panic!("{name}: {}", f.message));
            let log = log.borrow();
            let write = log.last().unwrap();
            assert!(
                write.path.contains("dry_run=false"),
                "{name}: {}",
                write.path
            );
            assert_eq!(fake::if_match(write), Some("\"e1\""), "{name}");
        }
    }

    #[test]
    fn a_412_changes_nothing_and_says_run_again() {
        for (name, command) in [
            ("set-mode", set_mode_block as Command),
            ("delete", delete_policy),
        ] {
            let (api, log) = fake::api(daemon(412));
            let mut out = Vec::new();
            let f = command(&api, &mut out).expect_err(name);
            assert_eq!(f.exit, 1, "{name}");
            assert!(
                f.message.ends_with("run the command again"),
                "{name}: {}",
                f.message
            );
            assert_eq!(f.problem["status"], 412, "{name}");
            // No result was printed; one write was tried, not retried.
            assert!(out.is_empty(), "{name}: {}", String::from_utf8_lossy(&out));
            let writes = log
                .borrow()
                .iter()
                .filter(|r| r.method != "GET" && r.path.contains("dry_run=false"))
                .count();
            assert_eq!(writes, 1, "{name}");
        }
    }
}
