//! `multipart/form-data` bodies (RFC 7578, RFC 2046 section 5.1).
//!
//! Each text part gives one `multipart` field named by the part's `name`
//! parameter with the part's content as its value. Each file part (one with
//! a `filename` parameter) gives one `multipart` field whose value is the
//! filename; file contents are not inspected (spec 3.2).
//!
//! Strict on structure, so that what is split into fields is what the RFC
//! means: lines end in CRLF, a delimiter is `--boundary` at the start of the
//! body or after CRLF, followed by `--` or optional spaces and CRLF. A
//! `--boundary` followed by anything else is content, and sets
//! `partial_parse` because parsers disagree on it. The preamble and the
//! epilogue are ignored, as RFC 2046 requires. When the structure is broken
//! (no delimiter at all, a header line without a colon, headers that never
//! end), the data from the start of the broken part to the end of the body
//! becomes one `body_raw` field.
//!
//! Delimiters are found with a linear-time search, so a hostile body costs
//! time linear in its length.

use std::ops::Range;

use bytes::Bytes;

use super::{Out, is_ows};
use crate::normalised::LocationKind;

/// A parameter of a header value such as `form-data; name="a"`: the ranges
/// of its name and value in the header value. A quoted value's range is
/// inside the quotes; `backslash` marks a quoted value with a backslash in
/// it, which RFC 7578 servers disagree on (escape or literal).
#[derive(Debug, Clone)]
pub(super) struct Param {
    pub(super) name: Range<usize>,
    pub(super) value: Range<usize>,
    pub(super) backslash: bool,
}

/// Parses `; name=value; name="value"` from `start` to the end of `s`.
/// `Err` when the syntax is broken.
pub(super) fn parameters(s: &[u8], start: usize) -> Result<Vec<Param>, ()> {
    let mut params = Vec::new();
    let mut i = start;
    let skip = |mut i: usize| {
        while i < s.len() && is_ows(s[i]) {
            i += 1;
        }
        i
    };
    loop {
        i = skip(i);
        if i == s.len() {
            return Ok(params);
        }
        if s[i] != b';' {
            return Err(());
        }
        i = skip(i + 1);
        if i == s.len() {
            // A trailing `;` is common and harmless.
            return Ok(params);
        }
        let ns = i;
        while i < s.len() && !matches!(s[i], b'=' | b';' | b' ' | b'\t') {
            i += 1;
        }
        let name = ns..i;
        i = skip(i);
        if name.is_empty() || s.get(i) != Some(&b'=') {
            return Err(());
        }
        i = skip(i + 1);
        let (value, backslash) = if s.get(i) == Some(&b'"') {
            let vs = i + 1;
            let mut j = vs;
            let mut backslash = false;
            loop {
                match s.get(j) {
                    None => return Err(()),
                    Some(b'"') => break,
                    Some(b'\\') => {
                        backslash = true;
                        j += 2;
                    }
                    Some(_) => j += 1,
                }
            }
            i = j + 1;
            (vs..j, backslash)
        } else {
            let vs = i;
            while i < s.len() && !matches!(s[i], b';' | b' ' | b'\t') {
                i += 1;
            }
            (vs..i, false)
        };
        params.push(Param {
            name,
            value,
            backslash,
        });
    }
}

/// Knuth-Morris-Pratt search for one needle, so that finding every delimiter
/// is linear in the body length whatever the body holds.
struct Finder {
    needle: Vec<u8>,
    fail: Vec<usize>,
}

impl Finder {
    fn new(needle: Vec<u8>) -> Self {
        let mut fail = vec![0; needle.len()];
        let mut k = 0;
        for i in 1..needle.len() {
            while k > 0 && needle[i] != needle[k] {
                k = fail[k - 1];
            }
            if needle[i] == needle[k] {
                k += 1;
            }
            fail[i] = k;
        }
        Finder { needle, fail }
    }

    /// The offset of the first occurrence at or after `from`.
    fn find(&self, hay: &[u8], from: usize) -> Option<usize> {
        let mut k = 0;
        for (i, &c) in hay.iter().enumerate().skip(from) {
            while k > 0 && c != self.needle[k] {
                k = self.fail[k - 1];
            }
            if c == self.needle[k] {
                k += 1;
                if k == self.needle.len() {
                    return Some(i + 1 - k);
                }
            }
        }
        None
    }
}

/// What follows `--boundary`.
enum After {
    /// `--`: the close delimiter.
    Close,
    /// Optional spaces and CRLF: a part starts at the offset.
    Open(usize),
    /// The body ends before it is clear.
    End,
    /// Anything else: not a delimiter.
    Not,
}

fn after(b: &[u8], at: usize) -> After {
    let rest = &b[at..];
    if rest.starts_with(b"--") {
        return After::Close;
    }
    if rest == b"-" {
        return After::End;
    }
    let mut i = at;
    while i < b.len() && is_ows(b[i]) {
        i += 1;
    }
    match &b[i..] {
        [] | [b'\r'] => After::End,
        [b'\r', b'\n', ..] => After::Open(i + 2),
        _ => After::Not,
    }
}

/// Splits a multipart body. `complete` is false when the body was cut at the
/// size limit; a missing close delimiter is then expected and does not set
/// `partial_parse`.
pub(super) fn parse(body: &Bytes, boundary: &[u8], complete: bool, out: &mut Out) {
    let b: &[u8] = body;
    let mut needle = b"\r\n--".to_vec();
    needle.extend_from_slice(boundary);
    let finder = Finder::new(needle);
    let dash_len = boundary.len() + 2;

    // The next delimiter at or after `from`: its offset (at the CRLF before
    // `--boundary`) and what follows it.
    let next = |from: usize, out: &mut Out| -> Option<(usize, After)> {
        let mut from = from;
        while let Some(at) = finder.find(b, from) {
            match after(b, at + finder.needle.len()) {
                After::Not => {
                    out.set_partial();
                    // The next delimiter starts with CR, which is not at
                    // `at + 1` (LF).
                    from = at + 2;
                }
                a => return Some((at, a)),
            }
        }
        None
    };

    // The first delimiter may start the body, without the CRLF before it.
    let first = if b.starts_with(&finder.needle[2..]) {
        match after(b, dash_len) {
            After::Not => {
                out.set_partial();
                next(0, out).map(|(at, a)| (at + 2, a))
            }
            a => Some((0, a)),
        }
    } else {
        next(0, out).map(|(at, a)| (at + 2, a))
    };
    let (mut part_start, mut p) = match first {
        Some((at, After::Open(p))) => (at, p),
        Some((_, After::Close)) => return,
        Some((_, _)) => {
            if complete {
                out.set_partial();
            }
            return;
        }
        None => {
            out.overflow(body.clone());
            return;
        }
    };

    loop {
        let Some(part) = headers(b, p) else {
            out.overflow(body.slice(part_start..));
            return;
        };
        if part.malformed {
            out.set_partial();
        }
        let (end, following) = match next(part.content, out) {
            Some((at, a)) => (at, Some(a)),
            None => (b.len(), None),
        };
        if out.room() == 0 {
            out.overflow(body.slice(part_start..));
            return;
        }
        let name = part.name.map_or_else(Bytes::new, |r| body.slice(r));
        let raw = match part.filename {
            Some(r) => body.slice(r),
            None => body.slice(part.content..end),
        };
        out.push_named(LocationKind::Multipart, LocationKind::Multipart, &name, raw);
        match following {
            Some(After::Open(n)) => {
                part_start = end + 2;
                p = n;
            }
            Some(After::Close) => return,
            Some(After::End | After::Not) | None => {
                if complete {
                    out.set_partial();
                }
                return;
            }
        }
    }
}

/// A part's headers, as found by [`headers`].
struct Part {
    /// The `name` parameter's value.
    name: Option<Range<usize>>,
    /// The `filename` (or `filename*`) parameter's value: a file part.
    filename: Option<Range<usize>>,
    /// Where the content starts.
    content: usize,
    /// Something was off (no `Content-Disposition`, no `name`, a repeated
    /// parameter, `filename*`, a backslash in a quoted value).
    malformed: bool,
}

/// Reads part headers from `p` up to and including the empty line. `None`
/// when they are broken or never end.
fn headers(b: &[u8], mut p: usize) -> Option<Part> {
    let mut part = Part {
        name: None,
        filename: None,
        content: 0,
        malformed: false,
    };
    let mut disposition = false;
    loop {
        let eol = b[p..].windows(2).position(|w| w == b"\r\n")? + p;
        if eol == p {
            part.content = p + 2;
            break;
        }
        let line = &b[p..eol];
        // Folded header lines are obsolete (RFC 7578 section 4.8 refers to
        // RFC 5322 without them in practice): broken.
        if is_ows(line[0]) {
            return None;
        }
        let colon = line.iter().position(|&c| c == b':')?;
        let name = &line[..colon];
        let name_end = name.iter().rposition(|&c| !is_ows(c)).map_or(0, |i| i + 1);
        if name[..name_end].eq_ignore_ascii_case(b"content-disposition") {
            if disposition {
                part.malformed = true;
            } else {
                disposition = true;
                disposition_params(b, p + colon + 1, eol, &mut part);
            }
        }
        p = eol + 2;
    }
    if part.name.is_none() {
        part.malformed = true;
    }
    Some(part)
}

/// Reads `form-data; name="..."; filename="..."` from `b[start..end]`.
fn disposition_params(b: &[u8], start: usize, end: usize, part: &mut Part) {
    let line = &b[..end];
    let mut i = start;
    while i < end && is_ows(b[i]) {
        i += 1;
    }
    let ts = i;
    while i < end && !matches!(b[i], b';' | b' ' | b'\t') {
        i += 1;
    }
    if !b[ts..i].eq_ignore_ascii_case(b"form-data") {
        part.malformed = true;
    }
    let Ok(params) = parameters(line, i) else {
        part.malformed = true;
        return;
    };
    for param in params {
        let pname = &b[param.name.clone()];
        let slot = if pname.eq_ignore_ascii_case(b"name") {
            &mut part.name
        } else if pname.eq_ignore_ascii_case(b"filename") {
            &mut part.filename
        } else if pname.eq_ignore_ascii_case(b"filename*") {
            // RFC 7578 section 4.2 says not to use it; servers differ.
            part.malformed = true;
            &mut part.filename
        } else {
            continue;
        };
        part.malformed |= param.backslash;
        if slot.is_some() {
            part.malformed = true;
        } else {
            *slot = Some(param.value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finder_matches_naive_search() {
        let hay = b"\r\n-\r\n--\r\n--b\r\n--bo\r\n--boundary\r\n--boundary";
        let f = Finder::new(b"\r\n--boundary".to_vec());
        assert_eq!(f.find(hay, 0), Some(18));
        assert_eq!(f.find(hay, 19), Some(30));
        assert_eq!(f.find(hay, 31), None);
        let f = Finder::new(b"aab".to_vec());
        assert_eq!(f.find(b"aaaab", 0), Some(2));
    }

    #[test]
    fn parameter_syntax() {
        let s = br#"form-data; name="a;b"; filename=x.txt ;"#;
        let p = parameters(s, 9).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(&s[p[0].name.clone()], b"name");
        assert_eq!(&s[p[0].value.clone()], b"a;b");
        assert_eq!(&s[p[1].value.clone()], b"x.txt");
        assert!(parameters(b"; name", 0).is_err());
        assert!(parameters(br#"; name="open"#, 0).is_err());
        assert!(parameters(b" x", 0).is_err());
        let p = parameters(br#"; a="q\"x""#, 0).unwrap();
        assert!(p[0].backslash);
    }
}
