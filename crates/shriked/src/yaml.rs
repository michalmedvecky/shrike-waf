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

/// Strips the `error: line N column M: ` prefix, a trailing
/// ` at line N, column M` and anything after the first line, so the caller
/// can put the file and line in front. Rewrites serde's wording into the
/// message conventions where it is cheap to do so.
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
    rewrite(msg)
}

/// `unknown field `listn`, expected one of `listen`, ...` becomes
/// `unknown key listn (did you mean listen?)`; Rust type names become
/// plain words.
fn rewrite(msg: &str) -> String {
    if let Some(rest) = msg.strip_prefix("unknown field `")
        && let Some(end) = rest.find('`')
    {
        let key = &rest[..end];
        // rest[end..] is "`, expected one of `a`, `b`": the names are every
        // other piece between backquotes.
        let known: Vec<&str> = rest[end..]
            .split('`')
            .skip(2)
            .step_by(2)
            .filter(|k| !k.is_empty())
            .collect();
        return match closest(key, &known) {
            Some(k) => format!("unknown key {key} (did you mean {k}?)"),
            None if known.is_empty() => format!("unknown key {key}"),
            None => format!("unknown key {key} (known keys: {})", known.join(", ")),
        };
    }
    for (rust, plain) in [
        ("invalid u8", "expected a whole number"),
        ("invalid u16", "expected a whole number"),
        ("invalid u32", "expected a whole number"),
        ("invalid u64", "expected a whole number"),
        ("invalid usize", "expected a whole number"),
        ("invalid f64", "expected a number"),
    ] {
        if let Some(rest) = msg.strip_prefix(rust) {
            return format!("{plain}{rest}");
        }
    }
    msg.to_owned()
}

/// The known key nearest to `key`, if it is a likely typo (edit distance at
/// most 2, and less than the key's length).
fn closest<'a>(key: &str, known: &[&'a str]) -> Option<&'a str> {
    known
        .iter()
        .map(|k| (edit_distance(key, k), *k))
        .filter(|(d, _)| *d <= 2 && *d < key.len())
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
        assert_eq!(e.message, "unknown key b (known keys: a, mode)");
        let e = from_str::<T>("mdoe: x\n", 1).unwrap_err();
        assert_eq!(e.message, "unknown key mdoe (did you mean mode?)");
        let e = from_str::<T>("zzzzzz: x\n", 1).unwrap_err();
        assert_eq!(e.message, "unknown key zzzzzz (known keys: a, mode)");
    }

    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct N {
        n: u32,
    }

    #[test]
    fn messages_have_no_position_or_rust_types() {
        let e = from_str::<N>("n: \"4096\"\n", 1).unwrap_err();
        assert_eq!(e.line, Some(1));
        assert!(!e.message.contains("at line"), "{}", e.message);
        assert!(!e.message.contains("u32"), "{}", e.message);
    }

    #[test]
    fn edit_distance_counts_edits() {
        assert_eq!(edit_distance("listn", "listen"), 1);
        assert_eq!(edit_distance("", "ab"), 2);
        assert_eq!(edit_distance("abc", "abc"), 0);
    }

    #[test]
    fn off_is_a_string() {
        let t: T = from_str("mode: off\n", 1).unwrap();
        assert_eq!(t.mode.as_deref(), Some("off"));
        let v: serde_json::Value = from_str("m: off\nb: true\n", 1).unwrap();
        assert_eq!(v, serde_json::json!({"m": "off", "b": true}));
    }
}
