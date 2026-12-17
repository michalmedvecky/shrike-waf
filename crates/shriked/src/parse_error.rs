//! Parse errors of `shriked.yaml`, resource files and the API's resource
//! JSON, in one shape (dev-docs/conventions.md, "Messages"): the full key
//! path, the value, and what is allowed, without parser terms.
//!
//! ```text
//! api.listn: unknown key (did you mean api.listen?)
//! events.redaction: "detct" is not one of: default, none
//! connector.max_streams_per_connection: "lots" must be a whole number
//! ```
//!
//! The parsers (serde-saphyr, serde_json) report what went wrong in serde's
//! words; `serde_path_to_error` adds where. This module turns the pair into
//! the message. These strings reach API clients as C3 `422` messages, so
//! the unit tests pin one per error class.

use std::fmt::Write as _;

/// The longest value quoted in a message; longer ones are cut.
const MAX_VALUE_CHARS: usize = 64;

/// One step of a key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg {
    /// A mapping key.
    Key(String),
    /// A list index.
    Index(usize),
}

/// What is wrong, without the path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Problem {
    /// The last path step is a key the mapping does not accept.
    UnknownKey { known: Vec<String> },
    /// Any other problem, already worded.
    Text(String),
}

/// A parse error located by key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The key path from the document root; empty for the whole document.
    pub path: Vec<Seg>,
    /// For YAML, the line in the file when the parser knows it.
    pub line: Option<usize>,
    problem: Problem,
}

impl ParseError {
    /// Builds the error from the path `serde_path_to_error` recorded, the
    /// parser's message (without position) and, when known, the offending
    /// value as it appears in the input (`"lots"` quoted when it was a
    /// string, `0` bare when it was not).
    pub fn new(path: Option<&serde_path_to_error::Path>, raw: &str, value: Option<String>) -> Self {
        let mut segs: Vec<Seg> = path
            .into_iter()
            .flat_map(|p| p.iter())
            .filter_map(|s| match s {
                serde_path_to_error::Segment::Map { key } => Some(Seg::Key(cut_key(key))),
                serde_path_to_error::Segment::Seq { index } => Some(Seg::Index(*index)),
                serde_path_to_error::Segment::Enum { variant } => Some(Seg::Key(cut_key(variant))),
                serde_path_to_error::Segment::Unknown => None,
            })
            .collect();
        let value = value.or_else(|| value_in_message(raw));
        let problem = if let Some(rest) = raw.strip_prefix("unknown field `") {
            let end = rest.find('`').unwrap_or(rest.len());
            // serde_path_to_error records the unknown key as the last step;
            // add it if a parser did not.
            let key = Seg::Key(cut_key(&rest[..end]));
            if segs.last() != Some(&key) {
                segs.push(key);
            }
            Problem::UnknownKey {
                known: backquoted(&rest[end..]),
            }
        } else if let Some(rest) = raw.strip_prefix("missing field `") {
            let end = rest.find('`').unwrap_or(rest.len());
            segs.push(Seg::Key(cut_key(&rest[..end])));
            Problem::Text("missing key".into())
        } else {
            Problem::Text(describe(raw, value.as_deref()))
        };
        ParseError {
            path: segs,
            line: None,
            problem,
        }
    }

    /// The key path with dots, as `shriked.yaml` keys are written
    /// (`api.listen`, `events.redact_names[2]`); empty for the root.
    pub fn dotted(&self) -> String {
        dotted(&self.path)
    }

    /// The key path as a JSON Pointer (`/engines/0/mode`), as C3 errors
    /// carry it; empty for the root.
    pub fn pointer(&self) -> String {
        let mut s = String::new();
        for seg in &self.path {
            match seg {
                Seg::Key(k) => {
                    let _ = write!(s, "/{}", k.replace('~', "~0").replace('/', "~1"));
                }
                Seg::Index(i) => {
                    let _ = write!(s, "/{i}");
                }
            }
        }
        s
    }

    /// The message without the path. A suggested key is written the way
    /// `full_suggestion` asks: the whole dotted path (`api.listen`, for
    /// `shriked.yaml`, where the message starts with the dotted path) or
    /// the key alone (for resources, whose path is a separate pointer).
    pub fn problem(&self, full_suggestion: bool) -> String {
        match &self.problem {
            Problem::Text(t) => t.clone(),
            Problem::UnknownKey { known } => {
                let key = match self.path.last() {
                    Some(Seg::Key(k)) => k.as_str(),
                    _ => "",
                };
                let parent = dotted(&self.path[..self.path.len().saturating_sub(1)]);
                let full = |k: &str| {
                    if full_suggestion && !parent.is_empty() {
                        format!("{parent}.{k}")
                    } else {
                        k.to_owned()
                    }
                };
                let known: Vec<&str> = known.iter().map(String::as_str).collect();
                match closest(key, &known) {
                    Some(k) => format!("unknown key (did you mean {}?)", full(k)),
                    None if known.is_empty() => "unknown key".into(),
                    None => format!("unknown key (known keys: {})", known.join(", ")),
                }
            }
        }
    }

    /// `<dotted path>: <problem>`, the form for `shriked.yaml`.
    pub fn config_message(&self) -> String {
        let path = self.dotted();
        let problem = self.problem(true);
        if path.is_empty() {
            problem
        } else {
            format!("{path}: {problem}")
        }
    }
}

fn dotted(path: &[Seg]) -> String {
    let mut s = String::new();
    for seg in path {
        match seg {
            Seg::Key(k) => {
                if !s.is_empty() {
                    s.push('.');
                }
                s.push_str(k);
            }
            Seg::Index(i) => {
                let _ = write!(s, "[{i}]");
            }
        }
    }
    s
}

/// Deserializes a JSON value, locating any error by key path.
pub fn from_json<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, ParseError> {
    serde_path_to_error::deserialize(v)
        .map_err(|e| ParseError::new(Some(e.path()), &e.inner().to_string(), None))
}

/// Shows a value from the input: a string quoted, anything else as
/// written, cut at [`MAX_VALUE_CHARS`].
pub fn show_value(text: &str, is_string: bool) -> String {
    let cut: String = text.chars().take(MAX_VALUE_CHARS).collect();
    let cut = if cut.len() < text.len() {
        format!("{cut}...")
    } else {
        cut
    };
    if is_string { format!("{cut:?}") } else { cut }
}

/// The value serde_json names in its message: `invalid type: string "x",
/// expected ...`, `invalid value: integer `-1`, ...`, `unknown variant
/// `x`, ...`.
fn value_in_message(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix("unknown variant `") {
        let end = rest.find('`')?;
        return Some(show_value(&rest[..end], true));
    }
    let rest = raw
        .strip_prefix("invalid type: ")
        .or_else(|| raw.strip_prefix("invalid value: "))?;
    let rest = &rest[..rest.rfind(", expected ")?];
    if let Some(s) = rest.strip_prefix("string \"") {
        return Some(show_value(s.strip_suffix('"').unwrap_or(s), true));
    }
    // `integer `1``, `floating point `1.5``, `boolean `true``; maps and
    // sequences carry no value.
    let start = rest.find('`')?;
    let v = rest[start + 1..].strip_suffix('`')?;
    Some(show_value(v, false))
}

/// Words a parser message as a requirement on the value.
fn describe(raw: &str, value: Option<&str>) -> String {
    let with_value = |rule: &str| match value {
        Some(v) => format!("{v} {rule}"),
        None => rule.to_owned(),
    };
    // serde_json: "invalid type: <what>, expected <type>".
    let expected = raw
        .strip_prefix("invalid type: ")
        .or_else(|| raw.strip_prefix("invalid value: "))
        .and_then(|r| r.rfind(", expected ").map(|i| &r[i + 11..]));
    if let Some(rest) = raw.strip_prefix("unknown variant `") {
        let end = rest.find('`').unwrap_or(rest.len());
        let known = backquoted(&rest[end..]);
        let known: Vec<&str> = known.iter().map(String::as_str).collect();
        let hint = closest(&rest[..end], &known)
            .map(|k| format!(" (did you mean {k}?)"))
            .unwrap_or_default();
        return with_value(&format!("is not one of: {}{hint}", known.join(", ")));
    }
    let whole_number = |t: &str| {
        matches!(
            t,
            "u8" | "u16" | "u32" | "u64" | "usize" | "i8" | "i16" | "i32" | "i64" | "isize"
        )
    };
    let int_type = raw
        .strip_prefix("invalid ")
        .filter(|t| whole_number(t))
        .or(expected.filter(|t| whole_number(t)));
    if int_type.is_some() {
        let numeric = value.is_some_and(|v| v.parse::<i128>().is_ok());
        return with_value(if numeric {
            "is out of range"
        } else {
            "must be a whole number"
        });
    }
    if raw.starts_with("invalid floating point") || matches!(expected, Some("f32" | "f64")) {
        return with_value("must be a number");
    }
    if raw.starts_with("invalid boolean") || expected == Some("a boolean") {
        return with_value("must be true or false");
    }
    if raw.starts_with("expected string scalar") || expected == Some("a string") {
        return with_value("must be a string");
    }
    if raw.starts_with("expected mapping start")
        || expected.is_some_and(|e| e == "a map" || e.starts_with("struct "))
    {
        return "must be a mapping of keys to values".into();
    }
    if raw.starts_with("expected sequence start") || expected == Some("a sequence") {
        return "must be a list".into();
    }
    if let Some(rest) = raw.strip_prefix("duplicate mapping key") {
        let key = rest
            .trim_start_matches([':', ' '])
            .split([',', ' '])
            .next()
            .unwrap_or("")
            .trim_matches('`');
        return if key.is_empty() {
            "a key appears twice".into()
        } else {
            format!("key {key} appears twice")
        };
    }
    if let Some(e) = expected {
        return with_value(&format!(
            "is not valid here (expected {})",
            e.replace('`', "")
        ));
    }
    // Messages written by Shrike's own deserializers ("must be ...").
    if raw.starts_with("must ") || raw.starts_with("is ") {
        return with_value(raw);
    }
    raw.replace('`', "")
}

/// The names between backquotes in the rest of serde's message after the
/// offending name: "`, expected one of `a`, `b`".
fn backquoted(s: &str) -> Vec<String> {
    s.split('`')
        .skip(2)
        .step_by(2)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A key as a message shows it: cut at [`MAX_VALUE_CHARS`] characters, so
/// that a pasted blob in key position does not flood the log.
fn cut_key(key: &str) -> String {
    match key.char_indices().nth(MAX_VALUE_CHARS) {
        Some((i, _)) => format!("{}...", &key[..i]),
        None => key.to_owned(),
    }
}

/// The known name nearest to `key`, if it is a likely typo (edit distance
/// at most 2, and less than the key's length). Names whose length differs
/// by more than 2 cannot be that close and are skipped before the
/// quadratic distance.
fn closest<'a>(key: &str, known: &[&'a str]) -> Option<&'a str> {
    let len = key.chars().count();
    known
        .iter()
        .filter(|k| k.chars().count().abs_diff(len) <= 2)
        .map(|k| (edit_distance(key, k), *k))
        .filter(|(d, _)| *d <= 2 && *d < key.chars().count())
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::json;

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Mode {
        Off,
        Detect,
        Block,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Entry {
        config: String,
        mode: Mode,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Doc {
        name: String,
        #[serde(default)]
        on: bool,
        #[serde(default)]
        n: u32,
        #[serde(default)]
        ratio: f64,
        #[serde(default)]
        engines: Vec<Entry>,
    }

    fn json_err(v: serde_json::Value) -> (String, String) {
        let e = from_json::<Doc>(v).unwrap_err();
        (e.pointer(), e.problem(false))
    }

    #[test]
    fn json_messages_have_path_value_and_rule() {
        let cases = [
            (
                json!({"name": "a", "engines": [{"config": "c", "mode": "detct"}]}),
                "/engines/0/mode",
                "\"detct\" is not one of: off, detect, block (did you mean detect?)",
            ),
            (
                json!({"name": "a", "nme": 1}),
                "/nme",
                "unknown key (did you mean name?)",
            ),
            (
                json!({"name": "a", "zzzzzz": 1}),
                "/zzzzzz",
                "unknown key (known keys: name, on, n, ratio, engines)",
            ),
            (json!({"on": true}), "/name", "missing key"),
            (
                json!({"name": "a", "n": "lots"}),
                "/n",
                "\"lots\" must be a whole number",
            ),
            (json!({"name": "a", "n": -1}), "/n", "-1 is out of range"),
            (
                json!({"name": "a", "on": "yes"}),
                "/on",
                "\"yes\" must be true or false",
            ),
            (json!({"name": 7}), "/name", "7 must be a string"),
            (
                json!({"name": "a", "ratio": "x"}),
                "/ratio",
                "\"x\" must be a number",
            ),
            (
                json!({"name": "a", "engines": {}}),
                "/engines",
                "must be a list",
            ),
            (
                json!({"name": "a", "engines": [1]}),
                "/engines/0",
                "must be a mapping of keys to values",
            ),
        ];
        for (v, path, msg) in cases {
            assert_eq!(json_err(v.clone()), (path.into(), msg.into()), "{v}");
        }
    }

    #[test]
    fn no_parser_terms() {
        for v in [
            json!({"name": "a", "engines": [{"config": "c", "mode": 3}]}),
            json!({"name": "a", "engines": [{"config": "c", "mode": "x"}]}),
            json!([1]),
        ] {
            let (_, m) = json_err(v.clone());
            for jargon in ["`", "variant", "invalid type", "u32", "field"] {
                assert!(!m.contains(jargon), "{v}: {m}");
            }
        }
    }

    #[test]
    fn suggestions_use_the_full_path_in_config_messages() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Api {
            listen: String,
        }
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Top {
            api: Api,
        }
        let e = from_json::<Top>(json!({"api": {"listn": "x"}})).unwrap_err();
        assert_eq!(
            e.config_message(),
            "api.listn: unknown key (did you mean api.listen?)"
        );
        assert_eq!(e.problem(false), "unknown key (did you mean listen?)");
        assert_eq!(e.pointer(), "/api/listn");
    }

    #[test]
    fn long_values_are_cut() {
        let long = "x".repeat(100);
        let shown = show_value(&long, true);
        assert_eq!(shown, format!("\"{}...\"", "x".repeat(64)));
        assert_eq!(show_value("12", false), "12");
        let long_key = "k".repeat(10_000);
        let e = from_json::<Doc>(json!({"name": "a", long_key.clone(): 1})).unwrap_err();
        assert_eq!(e.pointer(), format!("/{}...", "k".repeat(64)));
        assert!(e.problem(false).starts_with("unknown key (known keys: "));
    }

    #[test]
    fn suggestions_are_near_in_length() {
        assert_eq!(closest("listn", &["listen", "lis"]), Some("listen"));
        assert_eq!(closest("ab", &["abcde"]), None);
        assert_eq!(closest(&"x".repeat(10_000), &["x"]), None);
    }

    #[test]
    fn edit_distance_counts_edits() {
        assert_eq!(edit_distance("listn", "listen"), 1);
        assert_eq!(edit_distance("", "ab"), 2);
        assert_eq!(edit_distance("abc", "abc"), 0);
    }
}
