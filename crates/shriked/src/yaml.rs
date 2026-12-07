//! YAML reading for `shriked.yaml` and resource files.
//!
//! YAML 1.2 booleans only (`true`, `false`), so that `mode: off` is the
//! string `off` and not a YAML 1.1 boolean. Duplicate keys are an error.

use serde::de::DeserializeOwned;

/// The largest YAML file read, in bytes. Configuration files are small; the
/// limit keeps a mistaken path (a log file, a model) from being parsed.
pub const MAX_FILE_BYTES: u64 = 4 << 20;

fn options() -> serde_saphyr::Options {
    let mut o = serde_saphyr::Options::default();
    o.strict_booleans = true;
    o.with_snippet = false;
    o
}

/// A YAML error: the 1-based line in the file when known, and a one-line
/// message without the position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    /// The line, counted from 1 in the whole file.
    pub line: Option<usize>,
    /// What is wrong.
    pub message: String,
}

/// Deserializes one YAML document. `first_line` is the file line the
/// document text starts on (1 for a whole file), so that reported lines
/// count in the file.
pub fn from_str<T: DeserializeOwned>(text: &str, first_line: usize) -> Result<T, YamlError> {
    serde_saphyr::from_str_with_options(text, options()).map_err(|e| {
        let line = e
            .location()
            .and_then(|l| usize::try_from(l.line()).ok())
            .filter(|l| *l > 0)
            .map(|l| l + first_line - 1);
        YamlError {
            line,
            message: clean_message(&e.without_snippet().to_string()),
        }
    })
}

/// Strips the `error: line N column M: ` prefix and anything after the
/// first line, so the caller can put the file and line in front.
fn clean_message(s: &str) -> String {
    let first = s.lines().next().unwrap_or("").trim();
    let first = first.strip_prefix("error: ").unwrap_or(first);
    if let Some(rest) = first.strip_prefix("line ")
        && let Some(i) = rest.find(": ")
        && rest[..i]
            .chars()
            .all(|c| c.is_ascii_digit() || c == ' ' || c.is_ascii_alphabetic())
    {
        return rest[i + 2..].to_owned();
    }
    first.to_owned()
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
    fn errors_carry_file_lines() {
        let e = from_str::<T>("a: x\nb: y\n", 10).unwrap_err();
        assert_eq!(e.line, Some(11));
        assert!(e.message.starts_with("unknown field `b`"), "{}", e.message);
    }

    #[test]
    fn off_is_a_string() {
        let t: T = from_str("mode: off\n", 1).unwrap();
        assert_eq!(t.mode.as_deref(), Some("off"));
        let v: serde_json::Value = from_str("m: off\nb: true\n", 1).unwrap();
        assert_eq!(v, serde_json::json!({"m": "off", "b": true}));
    }
}
