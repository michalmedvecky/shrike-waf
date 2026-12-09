//! JSON bodies: `json_name` for every key and `json` for every string leaf.
//!
//! A strict RFC 8259 parser without recursion: an explicit stack holds at
//! most [`MAX_JSON_DEPTH`] open containers. Bytes at or above 0x80 inside
//! strings are kept as they are, valid UTF-8 or not (spec 3.2 rule 3).
//!
//! On a syntax error, the data from the start of the token where the error
//! was found to the end of the body becomes one `body_raw` field: a string
//! cut by a truncated body is still inspected. Numbers, `true`, `false` and
//! `null` are checked but give no field.

use std::collections::HashSet;
use std::io::Write as _;

use bytes::Bytes;

use super::{MAX_JSON_DEPTH, Out, body_span, decode_bytes};
use crate::normalised::{FieldRef, LocationKind};

struct Container {
    array: bool,
    /// The next element's index (arrays).
    index: usize,
    /// The length of the path to this container.
    path_len: usize,
    /// Whether that path is valid UTF-8.
    path_utf8: bool,
    /// Decoded keys seen so far (objects): a duplicate sets `partial_parse`.
    keys: HashSet<Vec<u8>>,
    /// The `json_name` field whose value this container is, and where the
    /// container starts: its span's `value` is set when it closes.
    owner: Option<(usize, usize)>,
}

#[derive(Clone, Copy)]
enum Expect {
    Value,
    /// A key or `}` right after `{`.
    FirstKey,
    Key,
    /// A value or `]` right after `[`.
    FirstValue,
    AfterValue,
}

fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && matches!(b[pos], b' ' | b'\t' | b'\n' | b'\r') {
        pos += 1;
    }
    pos
}

/// The offset after the closing quote of the string that starts at `start`,
/// or `None` when it is not a valid JSON string.
fn scan_string(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        let c = *b.get(i)?;
        match c {
            b'"' => return Some(i + 1),
            b'\\' => match *b.get(i + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' => {
                    let h = b.get(i + 2..i + 6)?;
                    if !h.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    i += 6;
                }
                _ => return None,
            },
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
}

/// The offset after the number that starts at `start`, if it is one.
fn scan_number(b: &[u8], start: usize) -> Option<usize> {
    let digits = |mut i: usize| {
        let s = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        (i > s).then_some(i)
    };
    let mut i = start;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    i = match b.get(i)? {
        b'0' => i + 1,
        b'1'..=b'9' => digits(i)?,
        _ => return None,
    };
    if b.get(i) == Some(&b'.') {
        i = digits(i + 1)?;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        i = digits(i)?;
    }
    Some(i)
}

/// Splits a JSON body into fields.
pub(super) fn parse(body: &Bytes, out: &mut Out) {
    if let Err(at) = parse_inner(body, out) {
        out.overflow(body.slice(at..), body_span(at..body.len()));
    }
}

/// `Err(offset)`: the data from `offset` on becomes the `body_raw` field.
fn parse_inner(body: &Bytes, out: &mut Out) -> Result<(), usize> {
    let b: &[u8] = body;
    let mut stack: Vec<Container> = Vec::new();
    let mut path = Path::default();
    let mut state = Expect::Value;
    let mut pos = 0;
    // The `json_name` field whose value comes next.
    let mut key: Option<usize> = None;
    loop {
        pos = skip_ws(b, pos);
        match state {
            Expect::Value => {
                let c = *b.get(pos).ok_or(pos)?;
                let owner = key.take();
                let start = pos;
                match c {
                    b'{' | b'[' => {
                        if stack.len() == MAX_JSON_DEPTH {
                            return Err(pos);
                        }
                        let array = c == b'[';
                        stack.push(Container {
                            array,
                            index: 0,
                            path_len: path.bytes.len(),
                            path_utf8: path.utf8,
                            keys: HashSet::new(),
                            owner: owner.map(|i| (i, start)),
                        });
                        pos += 1;
                        state = if array {
                            Expect::FirstValue
                        } else {
                            Expect::FirstKey
                        };
                    }
                    b'"' => {
                        let end = scan_string(b, pos).ok_or(pos)?;
                        if out.room() == 0 {
                            return Err(pos);
                        }
                        let name = path.name(out);
                        let raw = pos + 1..end - 1;
                        out.push(
                            LocationKind::Json,
                            name,
                            body.slice(raw.clone()),
                            body_span(raw),
                        );
                        pos = end;
                        if let Some(i) = owner {
                            out.set_value_span(i, start..pos);
                        }
                        state = Expect::AfterValue;
                    }
                    b't' | b'f' | b'n' => {
                        let lit: &[u8] = match c {
                            b't' => b"true",
                            b'f' => b"false",
                            _ => b"null",
                        };
                        if !b[pos..].starts_with(lit) {
                            return Err(pos);
                        }
                        pos += lit.len();
                        if let Some(i) = owner {
                            out.set_value_span(i, start..pos);
                        }
                        state = Expect::AfterValue;
                    }
                    _ => {
                        pos = scan_number(b, pos).ok_or(pos)?;
                        if let Some(i) = owner {
                            out.set_value_span(i, start..pos);
                        }
                        state = Expect::AfterValue;
                    }
                }
            }
            Expect::FirstKey | Expect::Key => {
                if matches!(state, Expect::FirstKey) && b.get(pos) == Some(&b'}') {
                    pos += 1;
                    close(&mut stack, &mut path, out, pos);
                    state = Expect::AfterValue;
                    continue;
                }
                if b.get(pos) != Some(&b'"') {
                    return Err(pos);
                }
                let end = scan_string(b, pos).ok_or(pos)?;
                if out.room() == 0 {
                    return Err(pos);
                }
                let raw_range = pos + 1..end - 1;
                let raw = body.slice(raw_range.clone());
                let (decoded, ambiguous) = decode_bytes(LocationKind::JsonName, &raw);
                if ambiguous {
                    out.set_partial();
                }
                let top = stack.last_mut().expect("a key is inside an object");
                if !top.keys.insert(decoded.to_vec()) {
                    out.set_partial();
                }
                path.reset(top);
                path.push_key(&decoded);
                let name = path.name(out);
                key = Some(out.len());
                out.push_decoded(
                    LocationKind::JsonName,
                    name,
                    raw,
                    decoded,
                    body_span(raw_range),
                );
                pos = skip_ws(b, end);
                if b.get(pos) != Some(&b':') {
                    return Err(pos);
                }
                pos += 1;
                state = Expect::Value;
            }
            Expect::FirstValue => {
                if b.get(pos) == Some(&b']') {
                    pos += 1;
                    close(&mut stack, &mut path, out, pos);
                    state = Expect::AfterValue;
                } else {
                    element_path(&mut stack, &mut path);
                    state = Expect::Value;
                }
            }
            Expect::AfterValue => {
                let Some(top) = stack.last_mut() else {
                    return if pos == b.len() { Ok(()) } else { Err(pos) };
                };
                let close_byte = if top.array { b']' } else { b'}' };
                match b.get(pos) {
                    Some(b',') => {
                        pos += 1;
                        if top.array {
                            top.index += 1;
                            element_path(&mut stack, &mut path);
                            state = Expect::Value;
                        } else {
                            state = Expect::Key;
                        }
                    }
                    Some(&c) if c == close_byte => {
                        pos += 1;
                        close(&mut stack, &mut path, out, pos);
                    }
                    _ => return Err(pos),
                }
            }
        }
    }
}

/// The path of the current value, such as `user.address[0].city`.
struct Path {
    bytes: Vec<u8>,
    /// Whether `bytes` is valid UTF-8, kept up to date per segment so that
    /// naming a field never validates the whole path again.
    utf8: bool,
}

impl Default for Path {
    fn default() -> Self {
        Path {
            bytes: Vec::new(),
            utf8: true,
        }
    }
}

impl Path {
    /// Appends an object key: `.key` (no `.` at the start of the path), or
    /// `["key"]` with `"` and `\` escaped by a backslash when the key is
    /// empty or holds `.`, `[`, `]`, `"` or `\`, so that `{"a.b":1}` and
    /// `{"a":{"b":1}}` get different names.
    fn push_key(&mut self, key: &[u8]) {
        if !key.is_empty()
            && !key
                .iter()
                .any(|b| matches!(b, b'.' | b'[' | b']' | b'"' | b'\\'))
        {
            if !self.bytes.is_empty() {
                self.bytes.push(b'.');
            }
            self.bytes.extend_from_slice(key);
        } else {
            self.bytes.extend_from_slice(b"[\"");
            for &b in key {
                if matches!(b, b'"' | b'\\') {
                    self.bytes.push(b'\\');
                }
                self.bytes.push(b);
            }
            self.bytes.extend_from_slice(b"\"]");
        }
        self.utf8 &= std::str::from_utf8(key).is_ok();
    }

    /// Back to the path of container `c`.
    fn reset(&mut self, c: &Container) {
        self.bytes.truncate(c.path_len);
        self.utf8 = c.path_utf8;
    }

    /// The field name: the path, cut like
    /// [`FieldRef::truncated_name_len`] cuts it. Copies at most
    /// `MAX_NAME_BYTES`, however long the path.
    fn name(&self, out: &mut Out) -> Bytes {
        let max = FieldRef::MAX_NAME_BYTES;
        let len = if self.bytes.len() <= max {
            self.bytes.len()
        } else if self.utf8 {
            // The last character boundary at or before the limit.
            (0..=max)
                .rev()
                .find(|&i| (self.bytes[i] as i8) >= -0x40)
                .unwrap_or(0)
        } else {
            max
        };
        if len < self.bytes.len() {
            out.set_partial();
        }
        Bytes::copy_from_slice(&self.bytes[..len])
    }
}

/// Closes the innermost container, which ends just before `end`.
fn close(stack: &mut Vec<Container>, path: &mut Path, out: &mut Out, end: usize) {
    if let Some(c) = stack.pop() {
        path.reset(&c);
        if let Some((i, start)) = c.owner {
            out.set_value_span(i, start..end);
        }
    }
}

/// Sets the path to the current element of the innermost array: `[n]`
/// appended to the array's own path.
fn element_path(stack: &mut [Container], path: &mut Path) {
    let top = stack.last().expect("inside an array");
    path.reset(top);
    // Writing to a Vec cannot fail.
    let _ = write!(path.bytes, "[{}]", top.index);
}
