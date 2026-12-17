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
    crate::emit(out, mode, &page.raw, &ENGINE_LIST, human);
    Ok(())
}
