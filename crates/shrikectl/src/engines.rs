//! `shrikectl engines list`: `GET /v1/engines`, one page.

use std::io::Write;

use shrike_admin_client::ListEnginesParams;

use crate::Output;
use crate::api::Api;
use crate::problem::Failure;
use crate::redact::Rule;

/// What `--output redacted` shows of `EngineList`: all of it, as the
/// daemon produces every field.
pub static ENGINE_LIST: Rule = Rule::Object(&[
    (
        "items",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("version", Rule::Scalar),
        ])),
    ),
    ("next_cursor", Rule::Scalar),
]);

/// Runs `engines list`.
pub fn list(
    api: &Api,
    mode: Output,
    limit: Option<u64>,
    cursor: Option<String>,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let params = ListEnginesParams { cursor, limit };
    let page = api.call(|c| c.list_engines(&params))?;
    let human = || {
        let items = &page.value.items;
        let width = items.iter().map(|e| e.kind.len()).max().unwrap_or(0).max(4);
        let mut text = format!("{:<width$}  VERSION\n", "KIND");
        for e in items {
            text.push_str(&format!("{:<width$}  {}\n", e.kind.as_str(), e.version));
        }
        if let Some(next) = page.value.next_cursor.as_deref() {
            let limit = limit.map(|l| format!(" --limit {l}")).unwrap_or_default();
            text.push_str(&format!(
                "more: shrikectl engines list{limit} --cursor {next}\n"
            ));
        }
        text
    };
    crate::emit(out, mode, &page.raw, &ENGINE_LIST, human)
}

/// What `--output redacted` shows of an engine's config schema: all of
/// it. The schema is compiled into the daemon's engine; it holds nothing
/// from a client, the application or the operator.
pub static ENGINE_SCHEMA: Rule = Rule::Verbatim;

/// Runs `engines schema <kind>`: the JSON Schema of an engine config's
/// `spec`, printed as indented JSON in human mode.
pub fn schema(api: &Api, mode: Output, kind: &str, out: &mut dyn Write) -> Result<(), Failure> {
    let s = api.call(|c| c.get_engine_schema(kind))?;
    let human = || {
        let v: serde_json::Value = serde_json::from_slice(&s.raw).unwrap_or_default();
        serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
    };
    crate::emit(out, mode, &s.raw, &ENGINE_SCHEMA, human)?;
    Ok(())
}
