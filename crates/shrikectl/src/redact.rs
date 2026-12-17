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
    /// An array; each item follows the rule.
    Array(&'static Rule),
    /// An object; only the named fields are shown, each by its rule.
    Object(&'static [(&'static str, Rule)]),
    /// Shown as a fixed placeholder, whatever the value (for a field that
    /// must stay but whose content may not, such as a path: `{path}`).
    Placeholder(&'static str),
}

/// Applies `rule` to `value`; `None` when nothing of it may be shown.
pub fn apply(value: &Value, rule: &Rule) -> Option<Value> {
    match (rule, value) {
        (Rule::Scalar, Value::Array(_) | Value::Object(_)) => None,
        (Rule::Scalar, v) => Some(v.clone()),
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
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
    fn a_daemon_field_cannot_override_the_marker() {
        static ANY: Rule = Rule::Object(&[("redacted", Rule::Scalar)]);
        assert_eq!(
            document(&json!({"redacted": false}), &ANY),
            json!({"redacted": true})
        );
    }
}
