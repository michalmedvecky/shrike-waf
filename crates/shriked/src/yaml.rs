//! YAML reading for `shriked.yaml` and resource files.
//!
//! YAML 1.2 booleans only (`true`, `false`), so that `mode: off` is the
//! string `off` and not a YAML 1.1 boolean. Duplicate keys are an error.

use serde::de::DeserializeOwned;

use crate::parse_error::{ParseError, show_value};

/// The largest YAML file read, in bytes. Configuration files are small; the
/// limit keeps a mistaken path (a log file, a model) from being parsed.
pub const MAX_FILE_BYTES: u64 = 4 << 20;

fn options() -> serde_saphyr::Options {
    let mut o = serde_saphyr::Options::default();
    o.strict_booleans = true;
    o.with_snippet = false;
    o
}

/// Deserializes one YAML document. `first_line` is the file line the
/// document text starts on (1 for a whole file), so that reported lines
/// count in the file. The error names the key path, the value and what is
/// allowed ([`ParseError`]).
pub fn from_str<T: DeserializeOwned>(text: &str, first_line: usize) -> Result<T, ParseError> {
    let path = std::cell::RefCell::new(None);
    serde_saphyr::with_deserializer_from_str_with_options(text, options(), |de| {
        serde_path_to_error::deserialize(de).map_err(|e| {
            *path.borrow_mut() = Some(e.path().clone());
            e.into_inner()
        })
    })
    .map_err(|e| {
        let location = e.location();
        let line = location
            .and_then(|l| usize::try_from(l.line()).ok())
            .filter(|l| *l > 0)
            .map(|l| l + first_line - 1);
        let value = location.and_then(|l| scalar_at(text, l.span()));
        let path = path.into_inner();
        let mut err = ParseError::new(
            path.as_ref(),
            &clean_message(&e.without_snippet().to_string()),
            value,
        );
        err.line = line;
        err
    })
}

/// The scalar the parser points at, shown for a message: quoted when it
/// was a string in the input. Mappings and lists are not shown.
fn scalar_at(text: &str, span: serde_saphyr::Span) -> Option<String> {
    let start = usize::try_from(span.byte_offset()?).ok()?;
    let len = usize::try_from(span.byte_len()?).ok()?;
    let raw = text.get(start..start.checked_add(len)?)?.trim();
    if raw.is_empty()
        || raw.starts_with(['[', '{', '-', '|', '>', '&', '*', '!']) && !is_number(raw)
    {
        return None;
    }
    if raw.contains('\n') {
        return None;
    }
    for q in ['"', '\''] {
        if let Some(inner) = raw.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return Some(show_value(inner, true));
        }
    }
    let plain = is_number(raw) || matches!(raw, "true" | "false" | "null" | "~");
    Some(show_value(raw, !plain))
}

fn is_number(s: &str) -> bool {
    s.parse::<f64>().is_ok()
}

/// Strips the `error: line N column M: ` prefix, a trailing
/// ` at line N, column M` and anything after the first line, so the caller
/// can put the file and line in front.
fn clean_message(s: &str) -> String {
    let first = s.lines().next().unwrap_or("").trim();
    let mut msg = first.strip_prefix("error: ").unwrap_or(first);
    if let Some(rest) = msg.strip_prefix("line ")
        && let Some(i) = rest.find(": ")
        && rest[..i]
            .chars()
            .all(|c| c.is_ascii_digit() || c == ' ' || c.is_ascii_alphabetic())
    {
        msg = &rest[i + 2..];
    }
    if let Some(i) = msg.rfind(" at line ")
        && msg[i + 9..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c == ' ' || c.is_ascii_lowercase())
    {
        msg = &msg[..i];
    }
    msg.to_owned()
}

/// One document of a multi-document file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document<'a> {
    /// The line its text starts on, counted from 1.
    pub first_line: usize,
    /// The document text, without the `---` marker line.
    pub text: &'a str,
}

/// Splits a file into its documents at `---` marker lines. Documents that
/// hold only blank lines and comments are left out.
///
/// The split is by lines, not by a full YAML parse: a marker is a line that
/// is exactly `---`, optionally followed by blanks or a comment. Text after
/// `--- ` on the marker line (an inline document) is not supported and is
/// reported by the parser as an error in the document before it.
pub fn split_documents(text: &str) -> Vec<Document<'_>> {
    let mut docs = Vec::new();
    let mut start = 0usize;
    let mut start_line = 1usize;
    let mut offset = 0usize;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_end();
        let is_marker = trimmed == "---"
            || trimmed
                .strip_prefix("---")
                .is_some_and(|r| r.trim_start().starts_with('#') && r.starts_with([' ', '\t']));
        if is_marker || trimmed == "..." {
            push_doc(&mut docs, &text[start..offset], start_line);
            start = offset + line.len();
            start_line = i + 2;
        }
        offset += line.len();
    }
    push_doc(&mut docs, &text[start..], start_line);
    docs
}

fn push_doc<'a>(docs: &mut Vec<Document<'a>>, text: &'a str, first_line: usize) {
    let empty = text.lines().all(|l| {
        let t = l.trim();
        t.is_empty() || t.starts_with('#')
    });
    if !empty {
        docs.push(Document { first_line, text });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[test]
    fn splits_documents_with_lines() {
        let text = "# c\nkind: A\n---\n\n---  # x\nkind: B\nname: b\n---\n";
        let docs = split_documents(text);
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].first_line, 1);
        assert_eq!(docs[0].text, "# c\nkind: A\n");
        assert_eq!(docs[1].first_line, 6);
        assert_eq!(docs[1].text, "kind: B\nname: b\n");
        assert!(split_documents("").is_empty());
        assert!(split_documents("# only\n---\n").is_empty());
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct T {
        a: Option<String>,
        mode: Option<String>,
    }

    #[test]
    fn errors_carry_file_lines_and_key_paths() {
        let e = from_str::<T>("a: x\nb: y\n", 10).unwrap_err();
        assert_eq!(e.line, Some(11));
        assert_eq!(e.config_message(), "b: unknown key (known keys: a, mode)");
        let e = from_str::<T>("mdoe: x\n", 1).unwrap_err();
        assert_eq!(e.config_message(), "mdoe: unknown key (did you mean mode?)");
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct N {
        #[serde(default)]
        n: u32,
        #[serde(default)]
        on: bool,
        #[serde(default)]
        list: Vec<u32>,
        #[serde(default)]
        inner: Option<Box<N>>,
    }

    /// One message per error class, as an operator sees it after the file
    /// and line (M5, #60 T4-3). The values are shown as written.
    #[test]
    fn yaml_messages_have_path_value_and_rule() {
        let cases = [
            ("n: lots\n", 1, "n: \"lots\" must be a whole number"),
            ("n: \"4096\"\n", 1, "n: \"4096\" must be a whole number"),
            ("n: -1\n", 1, "n: -1 is out of range"),
            ("on: yes\n", 1, "on: \"yes\" must be true or false"),
            ("inner:\n  on: 1\n", 2, "inner.on: 1 must be true or false"),
            (
                "inner:\n  nn: 1\n",
                2,
                "inner.nn: unknown key (did you mean inner.n?)",
            ),
            ("list: [1, x]\n", 1, "list[1]: \"x\" must be a whole number"),
            ("list: 3\n", 1, "list: must be a list"),
            (
                "inner: [\n",
                1,
                "inner: must be a mapping of keys to values",
            ),
            (
                "inner: 5\n",
                1,
                "inner: must be a mapping of keys to values",
            ),
            ("n: 1\nn: 2\n", 2, "key n appears twice"),
        ];
        for (text, line, msg) in cases {
            let e = from_str::<N>(text, 1).unwrap_err();
            assert_eq!(
                (e.line, e.config_message().as_str()),
                (Some(line), msg),
                "{text:?}"
            );
        }
    }

    #[test]
    fn off_is_a_string() {
        let t: T = from_str("mode: off\n", 1).unwrap();
        assert_eq!(t.mode.as_deref(), Some("off"));
        let v: serde_json::Value = from_str("m: off\nb: true\n", 1).unwrap();
        assert_eq!(v, serde_json::json!({"m": "off", "b": true}));
    }
}
