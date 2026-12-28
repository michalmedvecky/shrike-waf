//! Resources as YAML: `show` prints one in the schema of a resource file,
//! and `apply -f` reads a file of them (design sections 3 and 7), so that
//! `show`, edit, `apply -f` is a round trip.
//!
//! The writer is a small block-style emitter over JSON values instead of
//! a YAML serializer dependency: resources are plain maps, lists, strings,
//! numbers and booleans. A string is written plain only when it cannot be
//! read back as anything else; otherwise it is double-quoted (a JSON
//! string is a valid YAML double-quoted scalar), so `off` comes out as
//! `"off"` and reads as a string in every YAML parser, not only in
//! `shriked`'s YAML 1.2 one.

use serde_json::{Map, Value};

/// One resource as a YAML document. `origin` and a delivered resource's
/// `control_plane` are read only, so they are written as comments above
/// the document, not as keys.
pub fn resource(value: &Value) -> String {
    let mut text = String::new();
    let mut body = value.clone();
    if let Some(map) = body.as_object_mut() {
        if let Some(origin) = map.remove("origin") {
            text.push_str(&format!("# origin: {}\n", origin.as_str().unwrap_or("?")));
        }
        if let Some(cp) = map.remove("control_plane") {
            let f = |k| cp[k].as_str().map(crate::events::clean);
            text.push_str(&format!(
                "# config set {} of the control plane {}: change it there\n",
                f("config_set").unwrap_or_else(|| "?".into()),
                f("url").unwrap_or_else(|| "?".into())
            ));
        }
    }
    text.push_str(&to_yaml(&body));
    text
}

/// A value as block-style YAML. A map puts `kind` and `name` first.
pub fn to_yaml(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::Object(m) if !m.is_empty() => map(m, 0, &mut out),
        Value::Array(a) if !a.is_empty() => seq(a, 0, &mut out),
        v => {
            out.push_str(&scalar(v));
            out.push('\n');
        }
    }
    out
}

fn ordered(m: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let first = ["kind", "name"];
    let mut entries: Vec<_> = first.iter().filter_map(|k| m.get_key_value(*k)).collect();
    entries.extend(m.iter().filter(|(k, _)| !first.contains(&k.as_str())));
    entries
}

fn map(m: &Map<String, Value>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (k, v) in ordered(m) {
        out.push_str(&format!("{pad}{}:", string(k)));
        match v {
            Value::Object(c) if !c.is_empty() => {
                out.push('\n');
                map(c, indent + 2, out);
            }
            Value::Array(a) if !a.is_empty() => {
                out.push('\n');
                seq(a, indent + 2, out);
            }
            v => {
                out.push(' ');
                out.push_str(&scalar(v));
                out.push('\n');
            }
        }
    }
}

fn seq(a: &[Value], indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for v in a {
        match v {
            Value::Object(c) if !c.is_empty() => {
                // The map at indent + 2, its first line's indent replaced
                // by the dash.
                let mut item = String::new();
                map(c, indent + 2, &mut item);
                out.push_str(&pad);
                out.push_str("- ");
                out.push_str(&item[indent + 2..]);
            }
            Value::Array(c) if !c.is_empty() => {
                out.push_str(&format!("{pad}-\n"));
                seq(c, indent + 2, out);
            }
            v => out.push_str(&format!("{pad}- {}\n", scalar(v))),
        }
    }
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => string(s),
        Value::Object(_) => "{}".into(),
        Value::Array(_) => "[]".into(),
        // null, booleans and numbers read back the same in YAML.
        other => other.to_string(),
    }
}

/// Words that YAML 1.1 or 1.2 reads as something other than a string.
const RESERVED: [&str; 12] = [
    "true", "false", "null", "yes", "no", "on", "off", "y", "n", "~", ".inf", ".nan",
];

fn string(s: &str) -> String {
    let plain = s
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '/' || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@+-".contains(c))
        && !s.ends_with(':')
        && !RESERVED.contains(&s.to_ascii_lowercase().as_str());
    if plain {
        s.to_owned()
    } else {
        Value::String(s.to_owned()).to_string()
    }
}

/// Why a file is not YAML resources.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    /// The 1-based line, when known.
    pub line: Option<u64>,
    /// What is wrong, one line.
    pub message: String,
}

/// Reads every document of a multi-document YAML file, YAML 1.2 booleans
/// only (as `shriked` reads resource files, so `mode: off` is a string).
/// Empty documents are skipped. Each document must be a map; the daemon
/// validates the rest.
pub fn documents(text: &str) -> Result<Vec<Value>, ParseError> {
    let mut options = serde_saphyr::Options::default();
    options.strict_booleans = true;
    options.with_snippet = false;
    let docs: Vec<Value> =
        serde_saphyr::from_str_multiple_with_options(text, options).map_err(|e| {
            let line = e.location().map(|l| l.line()).filter(|l| *l > 0);
            let full = e.without_snippet().to_string();
            let first = full.lines().next().unwrap_or("invalid YAML").trim();
            ParseError {
                line,
                message: first.strip_prefix("error: ").unwrap_or(first).to_owned(),
            }
        })?;
    let docs: Vec<Value> = docs.into_iter().filter(|d| !d.is_null()).collect();
    if let Some(i) = docs.iter().position(|d| !d.is_object()) {
        return Err(ParseError {
            line: None,
            message: format!("document {} is not a map of a resource", i + 1),
        });
    }
    if docs.is_empty() {
        return Err(ParseError {
            line: None,
            message: "the file holds no resources".into(),
        });
    }
    Ok(docs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_resource_round_trips_through_yaml() {
        let v = json!({
            "kind": "Exception", "name": "e1", "origin": "api", "site": "default",
            "configs": ["ml-default"],
            "match": {"path": {"kind": "exact", "value": "/search"},
                      "field": {"kind": "query", "name": "a b: c"}},
            "action": "exclude_field", "reason": "", "spec": {},
            "list": [[1, 2], [], {"mode": "off"}],
            "n": 20, "t": true, "z": null,
            "odd": ["off", "true", "123", "1.5", "-x", "# no", "x:", "", "ünï", "sha256:ab"]
        });
        let text = resource(&v);
        assert!(
            text.starts_with("# origin: api\nkind: Exception\nname: e1\n"),
            "{text}"
        );
        assert!(text.contains("\n    value: /search\n"), "{text}");
        assert!(text.contains("  - mode: \"off\"\n"), "{text}");
        let back = documents(&text).unwrap();
        let mut want = v.clone();
        want.as_object_mut().unwrap().remove("origin");
        assert_eq!(back, vec![want]);
    }

    #[test]
    fn several_documents_and_errors() {
        let docs = documents("kind: Site\nname: a\n---\n---\nkind: Policy\nmode: off\n").unwrap();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[1]["mode"], "off");
        let e = documents("kind: Site\nname: [\n").unwrap_err();
        assert!(e.line.is_some(), "{e:?}");
        assert!(documents("- a\n").is_err());
        assert!(documents("").is_err());
    }
}
