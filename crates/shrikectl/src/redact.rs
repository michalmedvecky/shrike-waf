//! `--output redacted`: the API's JSON reduced to what the WAF itself
//! produced, and counts (option B, decision 0013; ai-skill.md section 3).
//!
//! Redaction is an **allow list**. A [`Rule`] describes, per response
//! schema, the fields that may be shown; every field it does not name is
//! dropped, so a field the API adds later stays hidden until someone
//! decides it may be shown and adds it here. A value whose JSON type does
//! not match its rule (an object where a scalar was expected) is dropped
//! too. The result carries `"redacted": true`.
//!
//! Each command declares the rule of its response next to the code that
//! prints it (`STATUS`, `ENGINE_LIST`). Later commands add theirs (events,
//! summaries, exceptions, revisions) here, with a test that seeds canary
//! strings into every field that comes from a client or the application.

use serde_json::{Map, Value};

/// What may be shown of one JSON value.
#[derive(Debug)]
pub enum Rule {
    /// A string, number, boolean or `null`, shown as is.
    Scalar,
    /// A resource name: as [`Rule::Scalar`], except that the field hash of
    /// a name derived from an event (`event-<id>-<kind>-<8 hex>`, the hash
    /// of the field name) becomes `{h}` in every view. A dictionary attack
    /// on the hash would recover the field name.
    Name,
    /// An array; each item follows the rule.
    Array(&'static Rule),
    /// An object; only the named fields are shown, each by its rule.
    Object(&'static [(&'static str, Rule)]),
    /// `null` shown as is, anything else by the inner rule (for an object
    /// that may be `null`, such as `last_error`, so that "none" is not
    /// read as "hidden").
    OrNull(&'static Rule),
    /// Shown as a fixed placeholder, whatever the value (for a field that
    /// must stay but whose content may not, such as a path: `{path}`).
    Placeholder(&'static str),
    /// Computed by a function, for a value of which only a part may be
    /// shown (an exception's field name: `{name}`, or empty for kinds
    /// without one); `None` drops it.
    Map(fn(&Value) -> Option<Value>),
    /// Shown whole. Only for documents compiled into the daemon (an
    /// engine's config schema), which hold nothing from a client, the
    /// application or the operator.
    Verbatim,
}

/// Applies `rule` to `value`; `None` when nothing of it may be shown.
pub fn apply(value: &Value, rule: &Rule) -> Option<Value> {
    match (rule, value) {
        (Rule::Scalar, Value::Array(_) | Value::Object(_)) => None,
        (Rule::Scalar, v) => Some(v.clone()),
        (Rule::Name, Value::String(n)) => Some(Value::String(resource_name(n))),
        (Rule::Name, Value::Array(_) | Value::Object(_)) => None,
        (Rule::Name, v) => Some(v.clone()),
        (Rule::OrNull(_), Value::Null) => Some(Value::Null),
        (Rule::OrNull(r), v) => apply(v, r),
        (Rule::Array(item), Value::Array(items)) => Some(Value::Array(
            items.iter().filter_map(|v| apply(v, item)).collect(),
        )),
        (Rule::Object(fields), Value::Object(map)) => {
            let mut out = Map::new();
            for (name, rule) in *fields {
                if let Some(v) = map.get(*name).and_then(|v| apply(v, rule)) {
                    out.insert((*name).to_owned(), v);
                }
            }
            Some(Value::Object(out))
        }
        (Rule::Placeholder(p), _) => Some(Value::String((*p).to_owned())),
        (Rule::Map(f), v) => f(v),
        (Rule::Verbatim, v) => Some(v.clone()),
        _ => None,
    }
}

/// `name` with the field hash of a derived exception name replaced by
/// `{h}`; any other name unchanged.
pub fn resource_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix("event-")
        && let Some((head, hash)) = rest.rsplit_once('-')
        && hash.len() == 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return format!("event-{head}-{{h}}");
    }
    name.to_owned()
}

/// Redacts a whole response document: [`apply`], then `"redacted": true`
/// on the top-level object. A document that is not the object the rule
/// expects comes out as `{"redacted": true}`.
pub fn document(value: &Value, rule: &Rule) -> Value {
    let mut out = match apply(value, rule) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    out.insert("redacted".into(), Value::Bool(true));
    Value::Object(out)
}

/// What `--output redacted` shows of a daemon's problem details: the
/// type, status and the structure of `errors`, never a text the daemon
/// wrote. `detail` and `errors[].message` can quote what was being
/// validated, and that can be request data (a path or field name of an
/// exception derived from an event, rolled back or reloaded), so both
/// become `{detail}`/`{message}`; `file` (a resource file path) becomes
/// `{path}`. The human message and `--output json` keep them.
pub static PROBLEM: Rule = Rule::Object(&[
    ("type", Rule::Scalar),
    ("title", Rule::Scalar),
    ("status", Rule::Scalar),
    ("detail", Rule::Placeholder("{detail}")),
    (
        "errors",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("name", Rule::Name),
            ("path", Rule::Scalar),
            ("message", Rule::Placeholder("{message}")),
            ("file", Rule::Placeholder("{path}")),
            ("line", Rule::Scalar),
        ])),
    ),
    ("file", Rule::Placeholder("{path}")),
    ("control_plane", crate::resources::CONTROL_PLANE_SOURCE),
    (
        "referrers",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("name", Rule::Name),
        ])),
    ),
    ("revisions", Rule::Array(&Rule::Scalar)),
]);

/// A problem object as `--output redacted` prints it on stderr. Problems
/// from the daemon (they carry `status`), `invalid-file` (its detail
/// quotes the file) and `unexpected-response` (its detail carries the
/// decoder's error, which can quote the response) go through [`PROBLEM`];
/// the other client-side problems are built by `shrikectl` from its own
/// text and the command line, and are kept.
pub fn problem(value: &Value) -> Value {
    let from_daemon = value.get("status").is_some();
    let quotes_input = matches!(
        value.get("type").and_then(Value::as_str),
        Some("urn:shrike:problem:invalid-file" | "urn:shrike:problem:unexpected-response")
    );
    if from_daemon || quotes_input {
        document(value, &PROBLEM)
    } else {
        value.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn daemon_problems_lose_their_texts_and_file_paths() {
        let p = json!({
            "type": "urn:shrike:problem:validation-failed", "title": "T", "status": 422,
            "detail": "CANARY-1", "file": "/etc/CANARY-2",
            "errors": [{"kind": "Exception", "name": "x", "path": "/match/path/value",
                        "message": "CANARY-3", "file": "/etc/CANARY-4", "line": 3},
                       {"path": "/b", "message": "CANARY-6"}],
            "extra": "CANARY-5"
        });
        let r = problem(&p);
        assert!(!r.to_string().contains("CANARY"), "{r}");
        assert_eq!(r["type"], "urn:shrike:problem:validation-failed");
        assert_eq!(r["status"], 422);
        assert_eq!(r["errors"].as_array().map(Vec::len), Some(2));
        assert_eq!(r["errors"][0]["path"], "/match/path/value");
        assert_eq!(r["errors"][0]["line"], 3);
        assert_eq!(r["errors"][1]["message"], "{message}");
        assert_eq!(r["detail"], "{detail}");
        let usage = json!({"type": "urn:shrike:problem:usage-error", "title": "T", "detail": "d"});
        assert_eq!(problem(&usage), usage);
        let decode = json!({"type": "urn:shrike:problem:unexpected-response", "title": "T",
                            "detail": "invalid value: string \"CANARY\""});
        assert!(!problem(&decode).to_string().contains("CANARY"));
        let file =
            json!({"type": "urn:shrike:problem:invalid-file", "title": "T", "detail": "CANARY"});
        assert!(!problem(&file).to_string().contains("CANARY"));
    }

    static RULE: Rule = Rule::Object(&[
        ("id", Rule::Scalar),
        ("score", Rule::Scalar),
        ("tags", Rule::Array(&Rule::Scalar)),
        (
            "items",
            Rule::Array(&Rule::Object(&[("kind", Rule::Scalar)])),
        ),
        ("nested", Rule::Object(&[("ok", Rule::Scalar)])),
        ("path", Rule::Placeholder("{path}")),
    ]);

    #[test]
    fn fields_not_allowed_are_dropped_at_every_level() {
        let v = json!({
            "id": "01J", "score": 0.97, "secret": "CANARY-1",
            "tags": ["a", {"x": "CANARY-2"}],
            "items": [{"kind": "unix", "pid": 42, "address": "CANARY-3"}],
            "nested": {"ok": null, "body": "CANARY-4"},
            "path": "/CANARY-5"
        });
        let r = document(&v, &RULE);
        assert_eq!(
            r,
            json!({
                "id": "01J", "score": 0.97, "tags": ["a"],
                "items": [{"kind": "unix"}], "nested": {"ok": null},
                "path": "{path}", "redacted": true
            })
        );
        assert!(!r.to_string().contains("CANARY"));
    }

    #[test]
    fn a_value_of_the_wrong_shape_is_dropped() {
        let v = json!({"id": {"smuggled": "CANARY"}, "tags": "CANARY", "nested": ["CANARY"]});
        assert_eq!(document(&v, &RULE), json!({"redacted": true}));
        assert_eq!(
            document(&json!(["CANARY"]), &RULE),
            json!({"redacted": true})
        );
    }

    #[test]
    fn derived_exception_names_lose_their_field_hash_in_every_view() {
        // 5e884898: the first 8 hex of SHA-256("password"); a dictionary
        // attack on it recovers the field name.
        let derived = "event-01jdz3k7q4r8s6t2v9w5x1y0ab-form-5e884898";
        let want = "event-01jdz3k7q4r8s6t2v9w5x1y0ab-form-{h}";
        assert_eq!(resource_name(derived), want);
        for kept in [
            "default",
            "event-x",
            "my-event-5e884898",
            "event-a-5e88489z",
        ] {
            assert_eq!(resource_name(kept), kept);
        }
        let change = json!({"kind": "Exception", "name": derived, "operation": "created"});
        let exception = json!({"kind": "Exception", "name": derived, "origin": "api"});
        let views = [
            document(
                &json!({"revision": 2, "dry_run": false, "changes": [change]}),
                &crate::write::WRITE_RESULT,
            ),
            document(
                &json!({"revision": 2, "changes": [change], "resources": [exception]}),
                &crate::config::REVISION,
            ),
            document(
                &json!({"revision": 2, "changes": [change]}),
                &crate::config::REVISION_SUMMARY,
            ),
            document(&exception, &crate::resources::EXCEPTION),
            document(&exception, &crate::resources::RESOURCE),
            problem(&json!({
                "type": "urn:shrike:problem:conflict", "title": "T", "status": 409,
                "errors": [{"kind": "Exception", "name": derived, "message": "m"}],
                "referrers": [{"kind": "Exception", "name": derived}]
            })),
        ];
        for r in views {
            let text = r.to_string();
            assert!(!text.contains("5e884898"), "{text}");
            assert!(text.contains(want), "{text}");
        }
    }

    #[test]
    fn a_daemon_field_cannot_override_the_marker() {
        static ANY: Rule = Rule::Object(&[("redacted", Rule::Scalar)]);
        assert_eq!(
            document(&json!({"redacted": false}), &ANY),
            json!({"redacted": true})
        );
    }
}
