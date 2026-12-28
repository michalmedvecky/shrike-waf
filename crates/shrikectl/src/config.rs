//! `apply -f`, `reload` and `revisions` (design sections 3, 6 and 7).

use std::io::{Read, Write};
use std::path::Path;

use clap::Subcommand;
use serde_json::{Value, json};
use shrike_admin_client::types::WriteResult;
use shrike_admin_client::{ListRevisionsParams, ReloadResourcesParams, RollbackRevisionParams};

use crate::Output;
use crate::api::{Api, Body};
use crate::problem::{ClientProblem, Failure};
use crate::redact::Rule;
use crate::resources::{RESOURCE, more, table};
use crate::write::{self, Plan, Prompt, Undo, WriteFlags};

/// `revisions`.
#[derive(Debug, Subcommand)]
pub enum RevisionsCommand {
    /// List kept revisions, newest first (GET /v1/revisions).
    List {
        /// The most items on the page.
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
        /// The page to read, from a previous page's next_cursor.
        #[arg(long, value_name = "C")]
        cursor: Option<String>,
    },
    /// Show a revision and every resource active in it, as YAML.
    Show {
        /// The revision number.
        revision: u64,
    },
    /// Activate a revision's api-origin resources again, as a new revision.
    Rollback {
        /// The revision number.
        revision: u64,
        #[command(flatten)]
        write: WriteFlags,
    },
}

/// One `Change`: kind, name, operation and, for `replaced`, the origin
/// now active.
pub const CHANGE: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Name),
    ("operation", Rule::Scalar),
    ("origin", Rule::Scalar),
]);

/// `RevisionSummary`: what the daemon recorded about its own changes.
pub static REVISION_SUMMARY: Rule = Rule::Object(&[
    ("revision", Rule::Scalar),
    ("time", Rule::Scalar),
    ("cause", Rule::Scalar),
    ("source_revision", Rule::Scalar),
    ("changes", Rule::Array(&CHANGE)),
]);

static REVISION_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&REVISION_SUMMARY)),
    ("next_cursor", Rule::Scalar),
]);

/// `Revision`: the summary and the snapshot, each resource by
/// [`RESOURCE`].
pub static REVISION: Rule = Rule::Object(&[
    ("revision", Rule::Scalar),
    ("time", Rule::Scalar),
    ("cause", Rule::Scalar),
    ("source_revision", Rule::Scalar),
    ("changes", Rule::Array(&CHANGE)),
    ("resources", Rule::Array(&RESOURCE)),
]);

/// The path of `applyResources`, sent by hand (see [`Api::send_json`]);
/// `tests/coverage.rs` checks it against the contract.
pub const APPLY_PATH: &str = "/v1/apply";

/// The largest file `apply -f` reads, as `shriked` for resource files.
const MAX_FILE_BYTES: u64 = 4 << 20;

fn invalid_file(message: String) -> Failure {
    Failure::client(ClientProblem::InvalidFile, message)
}

/// Reads `path`, or stdin for `-`, at most `max` bytes.
pub fn read_input(path: &Path, max: u64) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let shown = path.display();
    let result = if path == Path::new("-") {
        std::io::stdin()
            .lock()
            .take(max + 1)
            .read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
    };
    result.map_err(|e| invalid_file(format!("cannot read {shown}: {}", io_reason(&e))))?;
    if bytes.len() as u64 > max {
        return Err(invalid_file(format!(
            "{shown} is larger than {max} bytes; is it the right file?"
        )));
    }
    Ok(bytes)
}

fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "no such file".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        _ => e.to_string().to_lowercase(),
    }
}

/// Runs `apply -f`.
pub fn apply(
    api: &Api,
    file: &Path,
    flags: WriteFlags,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    let bytes = read_input(file, MAX_FILE_BYTES)?;
    let shown = file.display();
    let text =
        String::from_utf8(bytes).map_err(|_| invalid_file(format!("{shown} is not UTF-8 text")))?;
    let docs = crate::yaml::documents(&text).map_err(|e| {
        invalid_file(match e.line {
            Some(n) => format!("{shown} line {n}: {}", e.message),
            None => format!("{shown}: {}", e.message),
        })
    })?;
    let asks = confirmations(api, &docs)?;
    let question = asks.question();
    let body = json!({ "resources": docs });
    let send = |dry: bool| {
        api.send_json::<WriteResult>("POST", format!("{APPLY_PATH}?dry_run={dry}"), &body)
    };
    let plan = Plan {
        flags,
        question,
        intro: String::new(),
        undo: Undo::RollbackUnguarded,
        send: &send,
    };
    write::run(plan, mode, out, prompt)
}

fn rank(mode: Option<&str>) -> u8 {
    match mode {
        Some("block") => 2,
        Some("detect") => 1,
        _ => 0,
    }
}

/// Why `apply -f` asks (section 6).
#[derive(Debug, Default, PartialEq, Eq)]
struct Asks {
    /// What reduces protection.
    reductions: Vec<String>,
    /// Engine entries that become `block`, as `set-mode block` asks.
    blocks: Vec<String>,
}

impl Asks {
    fn question(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.reductions.is_empty() {
            parts.push(format!(
                "This reduces protection: {}.",
                self.reductions.join("; ")
            ));
        }
        if !self.blocks.is_empty() {
            parts.push(format!(
                "This switches to block, which can block real users: {}.",
                self.blocks.join("; ")
            ));
        }
        (!parts.is_empty()).then(|| format!("Apply? {}", parts.join(" ")))
    }
}

/// The resource read now; `None` only when the API answers 404 (the
/// resource is new). Any other failure (401, 500, no answer) is returned:
/// it must never pass as "new" and skip the confirmation.
fn existing<T>(r: Result<Body<T>, Failure>) -> Result<Option<Body<T>>, Failure> {
    match r {
        Ok(b) => Ok(Some(b)),
        Err(f) if f.problem.get("status").and_then(Value::as_u64) == Some(404) => Ok(None),
        Err(f) => Err(f),
    }
}

/// What in `docs` asks (section 6): a policy whose engine entry gets a
/// lower mode or is removed, a `skip_engine` exception that is new or
/// changed, and an engine entry that becomes `block` (new ones included).
fn confirmations(api: &Api, docs: &[Value]) -> Result<Asks, Failure> {
    let mut asks = Asks::default();
    for doc in docs {
        let name = doc.get("name").and_then(Value::as_str).unwrap_or_default();
        match doc.get("kind").and_then(Value::as_str) {
            Some("Policy") => {
                let old = existing(api.call(|c| c.get_policy(name)))?;
                let old_entries: Vec<(String, String)> = old
                    .map(|o| {
                        o.value
                            .engines
                            .iter()
                            .map(|e| (e.config.as_str().to_owned(), e.mode.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let new_entries: Vec<(&str, &str)> = doc
                    .get("engines")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|n| {
                        let config = n.get("config").and_then(Value::as_str).unwrap_or_default();
                        (
                            config,
                            n.get("mode").and_then(Value::as_str).unwrap_or("off"),
                        )
                    })
                    .collect();
                for (config, old_mode) in &old_entries {
                    match new_entries.iter().find(|(c, _)| c == config) {
                        None => asks.reductions.push(format!(
                            "Policy {name} no longer runs {config} ({old_mode})"
                        )),
                        Some((_, m)) if rank(Some(m)) < rank(Some(old_mode)) => asks
                            .reductions
                            .push(format!("Policy {name}, config {config}: {old_mode} -> {m}")),
                        Some(_) => {}
                    }
                }
                for (config, m) in new_entries.iter().filter(|(_, m)| *m == "block") {
                    let old_mode = old_entries
                        .iter()
                        .find(|(c, _)| c == config)
                        .map_or("none", |(_, o)| o.as_str());
                    if old_mode != "block" {
                        asks.blocks
                            .push(format!("Policy {name}, config {config}: {old_mode} -> {m}"));
                    }
                }
            }
            Some("Exception")
                if doc.get("action").and_then(Value::as_str) == Some("skip_engine") =>
            {
                let old = existing(api.call(|c| c.get_exception(name)))?;
                let same = old.is_some_and(|old| {
                    let old: Value = serde_json::from_slice(&old.raw).unwrap_or_default();
                    ["site", "configs", "match", "action"]
                        .iter()
                        .all(|k| old.get(k) == doc.get(k))
                });
                if !same {
                    asks.reductions
                        .push(format!("Exception {name} skips engines"));
                }
            }
            _ => {}
        }
    }
    Ok(asks)
}

/// Runs `reload`. It does not ask: the files are the source of truth for
/// file-origin resources, and `--dry-run` validates them.
pub fn reload(
    api: &Api,
    dry_run: bool,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    let send =
        |dry: bool| api.call(|c| c.reload_resources(&ReloadResourcesParams { dry_run: Some(dry) }));
    let plan = Plan {
        flags: WriteFlags { dry_run, yes: true },
        question: None,
        intro: String::new(),
        undo: Undo::Files,
        send: &send,
    };
    write::run(plan, mode, out, prompt)
}

fn changes_text(changes: &[Value]) -> String {
    let mut lines: Vec<String> = changes
        .iter()
        .map(|c| {
            let f = |k| c.get(k).and_then(Value::as_str).unwrap_or("-");
            match c.get("origin").and_then(Value::as_str) {
                Some(o) => format!("{} {} {} (by {o})", f("kind"), f("name"), f("operation")),
                None => format!("{} {} {}", f("kind"), f("name"), f("operation")),
            }
        })
        .collect();
    lines.sort();
    lines.join(", ")
}

fn field(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(o) => o.to_string(),
    }
}

/// Runs `revisions ...`.
pub fn revisions(
    api: &Api,
    cmd: &RevisionsCommand,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    match cmd {
        RevisionsCommand::List { limit, cursor } => {
            let params = ListRevisionsParams {
                cursor: cursor.clone(),
                limit: *limit,
            };
            let page = api.call(|c| c.list_revisions(&params))?;
            let human = || {
                let v: Value = serde_json::from_slice(&page.raw).unwrap_or_default();
                let rows: Vec<Vec<String>> = v["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| {
                        vec![
                            field(r, "revision"),
                            field(r, "time"),
                            field(r, "cause"),
                            field(r, "source_revision"),
                            changes_text(r["changes"].as_array().map_or(&[], Vec::as_slice)),
                        ]
                    })
                    .collect();
                let mut text = table(&["REVISION", "TIME", "CAUSE", "SOURCE", "CHANGES"], &rows);
                text.push_str(&more(&v, "revisions list", *limit));
                text
            };
            crate::emit(out, mode, &page.raw, &REVISION_LIST, human)?;
            Ok(())
        }
        RevisionsCommand::Show { revision } => {
            let r = api.call(|c| c.get_revision(*revision))?;
            let human = || {
                let v: Value = serde_json::from_slice(&r.raw).unwrap_or_default();
                let mut text = format!(
                    "revision {}, {}, cause {}",
                    field(&v, "revision"),
                    field(&v, "time"),
                    field(&v, "cause")
                );
                if let Some(src) = v["source_revision"].as_u64() {
                    text.push_str(&source_note(v["cause"].as_str(), src));
                }
                text.push('\n');
                let changes = changes_text(v["changes"].as_array().map_or(&[], Vec::as_slice));
                if !changes.is_empty() {
                    text.push_str(&format!("changes: {changes}\n"));
                }
                for res in v["resources"].as_array().into_iter().flatten() {
                    text.push_str("---\n");
                    text.push_str(&crate::yaml::resource(res));
                }
                text
            };
            crate::emit(out, mode, &r.raw, &REVISION, human)?;
            Ok(())
        }
        RevisionsCommand::Rollback { revision, write } => {
            // The rollback result is a WriteResult with `skipped` (C3
            // 1.6.0); the raw body keeps `skipped` for `--output json`.
            let send = |dry: bool| {
                api.call(|c| {
                    c.rollback_revision(*revision, &RollbackRevisionParams { dry_run: Some(dry) })
                })
                .map(|b| crate::api::Body {
                    value: shrike_admin_client::types::WriteResult {
                        changes: b.value.changes,
                        dry_run: b.value.dry_run,
                        revision: b.value.revision,
                    },
                    raw: b.raw,
                    etag: b.etag,
                })
            };
            let plan = Plan {
                flags: *write,
                question: Some(format!(
                    "Roll back to revision {revision}? This can reduce protection."
                )),
                intro: String::new(),
                undo: Undo::RollbackUnguarded,
                send: &send,
            };
            write::run(plan, mode, out, prompt)
        }
    }
}

/// What `source_revision` means depends on the cause: the revision rolled
/// back to, or the revision repaired at start (some of its resources were
/// left out, so protection may be partial).
fn source_note(cause: Option<&str>, src: u64) -> String {
    match cause {
        Some("start_repair") => {
            format!(
                " (repaired revision {src}: resources that no longer validate were left out, listed as deleted in changes below)"
            )
        }
        _ => format!(" (to revision {src})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::document;

    #[test]
    fn source_note_names_a_repair_and_a_rollback() {
        assert_eq!(source_note(Some("rollback"), 3), " (to revision 3)");
        let note = source_note(Some("start_repair"), 7);
        assert!(note.contains("repaired revision 7"), "{note}");
        assert!(note.contains("left out"), "{note}");
    }

    #[test]
    fn a_revision_snapshot_is_redacted_per_resource() {
        let v = json!({
            "revision": 3, "time": "2026-12-03T09:00:00.000Z", "cause": "label",
            "source_revision": null,
            "changes": [{"kind": "Exception", "name": "x", "operation": "created"}],
            "resources": [
                {"kind": "Site", "name": "default", "origin": "api", "policy": "default"},
                {"kind": "Exception", "name": "x", "origin": "api", "site": "default",
                 "configs": ["c"], "action": "exclude_field", "reason": "CANARY-1",
                 "match": {"path": {"kind": "exact", "value": "/CANARY-2"},
                           "field": {"kind": "form", "name": "CANARY-3"}}}
            ]
        });
        let r = document(&v, &REVISION);
        assert!(!r.to_string().contains("CANARY"), "{r}");
        assert_eq!(r["resources"][0]["policy"], "default");
        assert_eq!(r["changes"][0]["operation"], "created");
    }

    #[test]
    fn revision_changes_keep_the_origin_of_a_replacement() {
        let v = json!({
            "items": [{"revision": 4, "time": "2026-12-03T09:00:00.000Z", "cause": "delivery",
                       "source_revision": null,
                       "changes": [{"kind": "Policy", "name": "edge", "operation": "replaced",
                                    "origin": "control_plane", "future": "CANARY"}]}],
            "next_cursor": null
        });
        let r = document(&v, &REVISION_LIST);
        assert!(!r.to_string().contains("CANARY"), "{r}");
        assert_eq!(r["items"][0]["changes"][0]["origin"], "control_plane");
        assert_eq!(
            changes_text(v["items"][0]["changes"].as_array().unwrap()),
            "Policy edge replaced (by control_plane)"
        );
    }

    use crate::api::fake;

    fn policy_doc(engines: Value) -> Value {
        json!({"kind": "Policy", "name": "default", "engines": engines})
    }

    fn current(mode: &str) -> Value {
        json!({"kind": "Policy", "name": "default", "origin": "api",
               "body": {"inspect": true, "max_bytes": 1}, "block": {"status": 403},
               "engines": [{"config": "e", "mode": mode}]})
    }

    #[test]
    fn only_a_404_means_new_any_other_error_stops_apply() {
        let skip = json!({"kind": "Exception", "name": "x", "action": "skip_engine"});
        for status in [401, 500] {
            for doc in [policy_doc(json!([])), skip.clone()] {
                let (api, log) = fake::api(move |_| {
                    fake::json(
                        status,
                        None,
                        json!({"type": "about:blank", "title": "T",
                                                    "status": status}),
                    )
                });
                let f = confirmations(&api, std::slice::from_ref(&doc)).unwrap_err();
                assert_eq!(f.problem["status"], status, "{doc}");
                assert_eq!(log.borrow().len(), 1, "no write after the failed read");
            }
        }
        let (api, _) = fake::api(|_| {
            fake::json(
                404,
                None,
                json!({"type": "urn:shrike:problem:not-found",
                                         "title": "T", "status": 404}),
            )
        });
        let asks = confirmations(&api, &[skip]).unwrap();
        assert_eq!(asks.reductions, ["Exception x skips engines"]);
    }

    #[test]
    fn apply_asks_when_an_engine_becomes_block() {
        let file = policy_doc(json!([{"config": "e", "mode": "block"}]));
        let (api, _) = fake::api(|_| fake::json(200, Some("\"e1\""), current("detect")));
        let asks = confirmations(&api, std::slice::from_ref(&file)).unwrap();
        assert!(asks.reductions.is_empty());
        assert_eq!(asks.blocks, ["Policy default, config e: detect -> block"]);
        assert_eq!(
            asks.question().unwrap(),
            "Apply? This switches to block, which can block real users: \
             Policy default, config e: detect -> block."
        );

        let (api, _) = fake::api(|_| fake::json(200, None, current("block")));
        let asks = confirmations(&api, std::slice::from_ref(&file)).unwrap();
        assert_eq!(asks, Asks::default(), "already block: no question");

        let (api, _) = fake::api(|_| {
            fake::json(
                404,
                None,
                json!({"type": "urn:shrike:problem:not-found",
                                         "title": "T", "status": 404}),
            )
        });
        let asks = confirmations(&api, &[file]).unwrap();
        assert_eq!(asks.blocks, ["Policy default, config e: none -> block"]);
    }
}
