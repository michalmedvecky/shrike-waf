//! `artifacts list|show|upload|delete`: immutable files by digest, such
//! as model bundles. Uploading and deleting create no revision and change
//! no protection, so they do not ask.

use std::io::Write;
use std::path::PathBuf;

use clap::Subcommand;
use serde_json::Value;
use shrike_admin_client::ListArtifactsParams;

use crate::Output;
use crate::api::Api;
use crate::problem::Failure;
use crate::redact::Rule;
use crate::resources::{more, table};

/// `artifacts`.
#[derive(Debug, Subcommand)]
pub enum ArtifactsCommand {
    /// List packaged and uploaded artifacts (GET /v1/artifacts).
    List {
        /// The most items on the page.
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
        /// The page to read, from a previous page's next_cursor.
        #[arg(long, value_name = "C")]
        cursor: Option<String>,
    },
    /// Show one artifact's metadata.
    Show {
        /// `sha256:<digest>` or `builtin:<name>`.
        reference: String,
    },
    /// Upload a file (`-`: stdin); prints its `sha256:` reference.
    Upload {
        /// The file.
        file: PathBuf,
    },
    /// Delete an uploaded artifact that no kept revision references.
    Delete {
        /// `sha256:<digest>`.
        reference: String,
    },
}

/// `Artifact`: metadata the daemon computed.
pub static ARTIFACT: Rule = Rule::Object(&[
    ("ref", Rule::Scalar),
    ("digest", Rule::Scalar),
    ("builtin", Rule::Scalar),
    ("size_bytes", Rule::Scalar),
    ("created_at", Rule::Scalar),
    ("revisions", Rule::Array(&Rule::Scalar)),
]);

static ARTIFACT_LIST: Rule = Rule::Object(&[
    ("items", Rule::Array(&ARTIFACT)),
    ("next_cursor", Rule::Scalar),
]);

/// The daemon's upload limit (C3, `uploadArtifact`).
const MAX_UPLOAD_BYTES: u64 = 256 << 20;

fn revisions(a: &Value) -> String {
    let r: Vec<String> = a["revisions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect();
    if r.is_empty() {
        "-".into()
    } else {
        r.join(",")
    }
}

fn s(a: &Value, k: &str) -> String {
    match &a[k] {
        Value::String(s) => s.clone(),
        Value::Null => "-".into(),
        o => o.to_string(),
    }
}

fn describe(a: &Value) -> String {
    format!(
        "ref         {}\ndigest      {}\nbuiltin     {}\nsize_bytes  {}\ncreated_at  {}\nrevisions   {}\n",
        s(a, "ref"),
        s(a, "digest"),
        s(a, "builtin"),
        s(a, "size_bytes"),
        s(a, "created_at"),
        revisions(a)
    )
}

/// Runs `artifacts ...`.
pub fn run(
    api: &Api,
    cmd: &ArtifactsCommand,
    mode: Output,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    match cmd {
        ArtifactsCommand::List { limit, cursor } => {
            let params = ListArtifactsParams {
                cursor: cursor.clone(),
                limit: *limit,
            };
            let page = api.call(|c| c.list_artifacts(&params))?;
            let human = || {
                let v: Value = serde_json::from_slice(&page.raw).unwrap_or_default();
                let rows: Vec<Vec<String>> = v["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|a| {
                        vec![
                            s(a, "ref"),
                            s(a, "builtin"),
                            s(a, "size_bytes"),
                            s(a, "created_at"),
                            revisions(a),
                        ]
                    })
                    .collect();
                let mut text = table(
                    &["REF", "BUILTIN", "SIZE_BYTES", "CREATED_AT", "REVISIONS"],
                    &rows,
                );
                text.push_str(&more(&v, "artifacts list", *limit));
                text
            };
            crate::emit(out, mode, &page.raw, &ARTIFACT_LIST, human)?;
        }
        ArtifactsCommand::Show { reference } => {
            let a = api.call(|c| c.get_artifact(reference))?;
            let v: Value = serde_json::from_slice(&a.raw).unwrap_or_default();
            crate::emit(out, mode, &a.raw, &ARTIFACT, || describe(&v))?;
        }
        ArtifactsCommand::Upload { file } => {
            let bytes = crate::config::read_input(file, MAX_UPLOAD_BYTES)?;
            let a = api.call(|c| c.upload_artifact(&bytes))?;
            let v: Value = serde_json::from_slice(&a.raw).unwrap_or_default();
            crate::emit(out, mode, &a.raw, &ARTIFACT, || {
                format!(
                    "{}stored; reference it from an engine config as {}\n",
                    describe(&v),
                    s(&v, "ref")
                )
            })?;
        }
        ArtifactsCommand::Delete { reference } => {
            api.call(|c| c.delete_artifact(reference))?;
            // 204: no body, so json and redacted print nothing.
            if mode == Output::Human {
                let _ = writeln!(out, "artifact {reference} deleted");
            }
        }
    }
    Ok(())
}
