//! `apply -f`, `reload` and `revisions` (design sections 3, 6 and 7).

use std::io::{Read, Write};
use std::path::Path;

use clap::Subcommand;
use serde_json::{Value, json};
use shrike_admin_client::types::WriteResult;
use shrike_admin_client::{ListRevisionsParams, ReloadResourcesParams, RollbackRevisionParams};

use crate::Output;
use crate::api::Api;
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

const CHANGE: Rule = Rule::Object(&[
    ("kind", Rule::Scalar),
    ("name", Rule::Scalar),
    ("operation", Rule::Scalar),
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
    let reasons = reductions(api, &docs);
    let question = (!reasons.is_empty())
        .then(|| format!("Apply? This reduces protection: {}.", reasons.join("; ")));
    let body = json!({ "resources": docs });
    let send =
        |dry: bool| api.send_json::<WriteResult>("POST", format!("/v1/apply?dry_run={dry}"), &body);
    let plan = Plan {
        flags,
        question,
        intro: String::new(),
        undo: Undo::Rollback,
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

/// What in `docs` reduces protection (section 6): a policy whose engine
/// entry gets a lower mode or is removed, and a `skip_engine` exception
/// that is new or changed. A resource that cannot be read now is new.
fn reductions(api: &Api, docs: &[Value]) -> Vec<String> {
    let mut reasons = Vec::new();
    for doc in docs {
        let name = doc.get("name").and_then(Value::as_str).unwrap_or_default();
        match doc.get("kind").and_then(Value::as_str) {
            Some("Policy") => {
                let Ok(old) = api.call(|c| c.get_policy(name)) else {
                    continue;
                };
                let new_entries = doc.get("engines").and_then(Value::as_array);
                for e in &old.value.engines {
                    let new_mode = new_entries.into_iter().flatten().find_map(|n| {
                        (n.get("config").and_then(Value::as_str) == Some(e.config.as_str()))
                            .then(|| n.get("mode").and_then(Value::as_str).unwrap_or("off"))
                    });
                    let config = e.config.as_str();
                    let old_mode = e.mode.to_string();
                    match new_mode {
                        None => reasons.push(format!(
                            "Policy {name} no longer runs {config} ({old_mode})"
                        )),
                        Some(m) if rank(Some(m)) < rank(Some(&old_mode)) => reasons
                            .push(format!("Policy {name}, config {config}: {old_mode} -> {m}")),
                        Some(_) => {}
                    }
                }
            }
            Some("Exception")
                if doc.get("action").and_then(Value::as_str) == Some("skip_engine") =>
            {
                let same = api.call(|c| c.get_exception(name)).ok().is_some_and(|old| {
                    let old: Value = serde_json::from_slice(&old.raw).unwrap_or_default();
                    ["site", "configs", "match", "action"]
                        .iter()
                        .all(|k| old.get(k) == doc.get(k))
                });
                if !same {
                    reasons.push(format!("Exception {name} skips engines"));
                }
            }
            _ => {}
        }
    }
    reasons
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
            format!("{} {} {}", f("kind"), f("name"), f("operation"))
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
                    text.push_str(&format!(" (to revision {src})"));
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
            let send = |dry: bool| {
                api.call(|c| {
                    c.rollback_revision(*revision, &RollbackRevisionParams { dry_run: Some(dry) })
                })
            };
            let plan = Plan {
                flags: *write,
                question: Some(format!(
                    "Roll back to revision {revision}? This can reduce protection."
                )),
                intro: String::new(),
                undo: Undo::Rollback,
                send: &send,
            };
            write::run(plan, mode, out, prompt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::document;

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
}
