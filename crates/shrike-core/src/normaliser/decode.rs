//! Value decoding (spec 3.2 rules 1 to 3).

use bytes::Bytes;

use super::MAX_DECODE_ROUNDS;
use crate::normalised::LocationKind;

/// How the values of a location kind are decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// Percent-decoding only.
    Percent,
    /// `+` becomes a space, then percent-decoding (`query`, `form` and their
    /// names; spec 3.2 rule 2).
    Form,
    /// JSON string escapes, then percent-decoding (`json`, `json_name`).
    Json,
}

fn scheme(kind: LocationKind) -> Scheme {
    match kind {
        LocationKind::Query
        | LocationKind::QueryName
        | LocationKind::Form
        | LocationKind::FormName => Scheme::Form,
        LocationKind::Json | LocationKind::JsonName => Scheme::Json,
        _ => Scheme::Percent,
    }
}

/// Decodes `value` the way the normaliser decodes a field of `kind` from its
/// raw bytes (spec 3.2):
///
/// 1. For `json` and `json_name`: JSON string escapes (`\"`, `\\`, `\/`,
///    `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` with surrogate pairs) become the
///    bytes they stand for, in UTF-8. An escape that is not valid JSON, and a
///    `\u` escape of a lone surrogate, is kept literally.
/// 2. For `query`, `query_name`, `form` and `form_name`: every `+` becomes a
///    space, once, before percent-decoding.
/// 3. For every kind: percent-decoding, repeated until a round decodes no
///    escape, at most [`MAX_DECODE_ROUNDS`] rounds. A `%` that is not
///    followed by two hex digits is kept literally.
/// 4. For every kind: fullwidth ASCII is folded ([`fold_fullwidth`]):
///    U+FF01 to U+FF5E become U+0021 to U+007E, and U+3000 (ideographic
///    space) a space. Once, last, so an escape that folding produces
///    (`％２７` to `%27`) is not decoded (decision 0021).
///
/// Bytes are otherwise never case-folded or Unicode-normalised, and invalid
/// UTF-8 is kept. The result is never longer than `value`. For every field `f` the
/// normaliser produces, `decode(f.kind, &f.raw) == f.decoded`.
///
/// Work and memory are linear in `value.len()`.
pub fn decode(kind: LocationKind, value: &[u8]) -> Vec<u8> {
    match decode_inner(scheme(kind), value) {
        (Some(v), _) => v,
        (None, _) => value.to_vec(),
    }
}

/// Decodes a raw value held in `Bytes`. Returns the decoded bytes (a cheap
/// clone of `raw` when nothing changed) and whether the value is ambiguous:
/// it held a lone surrogate escape, which parsers disagree on (`json` kinds
/// only), or a percent escape is left after [`MAX_DECODE_ROUNDS`] rounds,
/// which a backend that decodes once more would read differently.
pub(super) fn decode_bytes(kind: LocationKind, raw: &Bytes) -> (Bytes, bool) {
    match decode_inner(scheme(kind), raw) {
        (Some(v), ambiguous) => (Bytes::from(v), ambiguous),
        (None, ambiguous) => (raw.clone(), ambiguous),
    }
}

/// `None` when the value does not change.
fn decode_inner(scheme: Scheme, input: &[u8]) -> (Option<Vec<u8>>, bool) {
    let mut ambiguous = false;
    let mut buf: Option<Vec<u8>> = match scheme {
        Scheme::Form if input.contains(&b'+') => Some(
            input
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect(),
        ),
        Scheme::Json if input.contains(&b'\\') => {
            let (v, amb) = json_unescape(input);
            ambiguous = amb;
            Some(v)
        }
        _ => None,
    };
    let mut rounds = 0;
    for _ in 0..MAX_DECODE_ROUNDS {
        if !buf.as_deref().unwrap_or(input).contains(&b'%') {
            break;
        }
        let v = buf.get_or_insert_with(|| input.to_vec());
        if !percent_round(v) {
            break;
        }
        rounds += 1;
    }
    // A round that decodes nothing leaves no escape, so one can be left only
    // when every round decoded something.
    if rounds == MAX_DECODE_ROUNDS && buf.as_deref().is_some_and(has_escape) {
        ambiguous = true;
    }
    if let Some(folded) = fold_fullwidth(buf.as_deref().unwrap_or(input)) {
        buf = Some(folded);
    }
    (buf, ambiguous)
}

/// Folds fullwidth ASCII to ASCII (decision 0021): the three-byte UTF-8 of
/// U+FF01 to U+FF5E becomes the byte U+0021 to U+007E, and that of U+3000
/// (ideographic space) a space, as NFKC would map them. Nothing else changes,
/// invalid UTF-8 included: a byte sequence is folded only where a UTF-8
/// decoder would read that character, and UTF-8 is self-synchronising, so
/// matching the three bytes anywhere is exact. `None` when nothing folds.
pub(crate) fn fold_fullwidth(input: &[u8]) -> Option<Vec<u8>> {
    // The lead byte of every folded character is EF or E3.
    let first = input.windows(3).position(|w| fullwidth(w).is_some())?;
    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&input[..first]);
    let mut i = first;
    while i < input.len() {
        if let Some(c) = input.get(i..i + 3).and_then(fullwidth) {
            out.push(c);
            i += 3;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    Some(out)
}

/// The ASCII byte a three-byte fullwidth form folds to.
fn fullwidth(w: &[u8]) -> Option<u8> {
    match *w {
        // U+FF01 to U+FF3F: EF BC 81 to EF BC BF.
        [0xEF, 0xBC, c @ 0x81..=0xBF] => Some(c - 0x81 + 0x21),
        // U+FF40 to U+FF5E: EF BD 80 to EF BD 9E.
        [0xEF, 0xBD, c @ 0x80..=0x9E] => Some(c - 0x80 + 0x60),
        // U+3000, ideographic space.
        [0xE3, 0x80, 0x80] => Some(b' '),
        _ => None,
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether `s` holds a `%` followed by two hex digits.
fn has_escape(s: &[u8]) -> bool {
    s.windows(3)
        .any(|w| w[0] == b'%' && hex(w[1]).is_some() && hex(w[2]).is_some())
}

/// One round of percent-decoding, in place. Returns whether an escape was
/// decoded.
fn percent_round(buf: &mut Vec<u8>) -> bool {
    let n = buf.len();
    let (mut r, mut w) = (0, 0);
    let mut changed = false;
    while r < n {
        let b = buf[r];
        if b == b'%'
            && r + 2 < n
            && let (Some(h), Some(l)) = (hex(buf[r + 1]), hex(buf[r + 2]))
        {
            buf[w] = (h << 4) | l;
            w += 1;
            r += 3;
            changed = true;
            continue;
        }
        buf[w] = b;
        w += 1;
        r += 1;
    }
    buf.truncate(w);
    changed
}

fn hex4(s: &[u8]) -> Option<u32> {
    if s.len() < 4 {
        return None;
    }
    s[..4]
        .iter()
        .try_fold(0u32, |acc, &b| Some((acc << 4) | u32::from(hex(b)?)))
}

/// Resolves JSON string escapes. Invalid escapes and lone surrogates are kept
/// literally; the flag reports a lone surrogate.
fn json_unescape(input: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len());
    let mut lone = false;
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b != b'\\' || i + 1 >= input.len() {
            out.push(b);
            i += 1;
            continue;
        }
        let simple = match input[i + 1] {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            i += 2;
            continue;
        }
        if input[i + 1] != b'u' {
            out.push(b);
            i += 1;
            continue;
        }
        let Some(cp) = hex4(&input[i + 2..]) else {
            out.push(b);
            i += 1;
            continue;
        };
        let (ch, len) = match cp {
            0xD800..=0xDBFF => {
                let low = input
                    .get(i + 6..i + 8)
                    .filter(|s| *s == b"\\u")
                    .and_then(|_| hex4(&input[i + 8..]))
                    .filter(|lo| (0xDC00..=0xDFFF).contains(lo));
                match low {
                    Some(lo) => (
                        char::from_u32(0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)),
                        12,
                    ),
                    None => (None, 6),
                }
            }
            0xDC00..=0xDFFF => (None, 6),
            _ => (char::from_u32(cp), 6),
        };
        match ch {
            Some(c) => {
                let mut tmp = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
            None => {
                lone = true;
                out.extend_from_slice(&input[i..i + len]);
            }
        }
        i += len;
    }
    (out, lone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(kind: LocationKind, s: &[u8]) -> Vec<u8> {
        decode(kind, s)
    }

    #[test]
    fn fullwidth_folds_after_percent_decoding() {
        let q = LocationKind::Query;
        let p = LocationKind::Path;
        let j = LocationKind::Json;
        // Every fullwidth ASCII character, and the ideographic space.
        let all: String = (0xFF01..=0xFF5Eu32)
            .chain([0x3000])
            .map(|u| char::from_u32(u).unwrap())
            .collect();
        let ascii: Vec<u8> = (0x21..=0x7Eu8).chain(*b" ").collect();
        assert_eq!(d(p, all.as_bytes()), ascii);
        // Raw, percent-encoded once or twice, or as JSON escapes.
        assert_eq!(d(q, "＜ｓｃｒｉｐｔ＞".as_bytes()), b"<script>");
        assert_eq!(d(q, b"%EF%BC%9Cscript%EF%BC%9E"), b"<script>");
        assert_eq!(d(q, b"%25EF%25BC%259C"), b"<");
        assert_eq!(d(j, br"\uFF07 OR 1=1"), b"' OR 1=1");
        assert_eq!(
            d(p, "ｕｎｉｏｎ\u{3000}ｓｅｌｅｃｔ".as_bytes()),
            b"union select"
        );
        // Folding is last and once: an escape it makes is not decoded, and
        // a fullwidth plus is not a space.
        assert_eq!(d(q, "％２７".as_bytes()), b"%27");
        assert_eq!(d(q, "a＋b".as_bytes()), b"a+b");
        // Nothing else: the boundaries, halfwidth forms, other scripts,
        // NFKC-only mappings, and invalid UTF-8 around a fullwidth form.
        for kept in [
            "\u{FF00}",
            "\u{FF5F}",
            "\u{FF61}",
            "\u{FFE5}",
            "日本語",
            "ﬁ",
            "①",
            "é",
        ] {
            assert_eq!(d(p, kept.as_bytes()), kept.as_bytes(), "{kept:?}");
        }
        assert_eq!(d(p, b"\xEF\xBC"), b"\xEF\xBC");
        assert_eq!(d(p, b"\xE0\xEF\xBC\x81\xBC\x81"), b"\xE0!\xBC\x81");
        assert_eq!(d(p, b"%EF%BC%81%EF"), b"!\xEF");
        // Shorter, never longer.
        assert_eq!(d(p, "ＡＢＣ".as_bytes()).len(), 3);
    }

    #[test]
    fn percent_rounds() {
        let p = LocationKind::Path;
        assert_eq!(d(p, b"/a%20b"), b"/a b");
        assert_eq!(d(p, b"%2527"), b"'");
        assert_eq!(d(p, b"%252527"), b"'");
        assert_eq!(d(p, b"%25252527"), b"%27", "at most three rounds");
        assert_eq!(d(p, b"%zz%4%%41"), b"%zz%4%A");
        assert_eq!(d(p, b"%"), b"%");
        assert_eq!(d(p, b"%4"), b"%4");
        assert_eq!(d(p, b"%41"), b"A");
        assert_eq!(d(p, b"%ff%FE"), b"\xff\xfe");
        assert_eq!(d(p, b"a+b"), b"a+b", "no plus rule outside query and form");
        assert_eq!(d(p, b""), b"");
    }

    #[test]
    fn plus_once_before_percent() {
        let q = LocationKind::Query;
        assert_eq!(d(q, b"a+b%2Bc"), b"a b+c");
        assert_eq!(d(LocationKind::FormName, b"+"), b" ");
        assert_eq!(d(q, b"%252B"), b"+", "a decoded plus stays a plus");
    }

    #[test]
    fn json_escapes() {
        let j = LocationKind::Json;
        assert_eq!(d(j, br#"\"\\\/\b\f\n\r\t"#), b"\"\\/\x08\x0c\n\r\t");
        assert_eq!(d(j, br"'"), b"'");
        assert_eq!(d(j, br"\u00e9"), "é".as_bytes());
        assert_eq!(d(j, br"\ud83d\ude00"), "😀".as_bytes());
        assert_eq!(d(j, br"%27"), b"'", "escapes, then percent");
        assert_eq!(d(j, br"\ud800"), br"\ud800");
        assert_eq!(d(j, br"\ud800x"), br"\ud800x");
        assert_eq!(d(j, br"\ude00\ud83d"), br"\ude00\ud83d");
        assert_eq!(d(j, br"\ud83d\u0041"), b"\\ud83dA");
        assert_eq!(d(j, br"\x\u12"), br"\x\u12");
        assert_eq!(d(j, b"\\"), b"\\");
        assert_eq!(d(j, br"\u0000"), b"\0");
        let (_, lone) = decode_bytes(j, &Bytes::from_static(br"a\udfff"));
        assert!(lone);
        let (_, lone) = decode_bytes(j, &Bytes::from_static(br"\ud83d\ude00"));
        assert!(!lone);
    }

    #[test]
    fn unchanged_values_are_not_copied() {
        let raw = Bytes::from_static(b"plain value");
        let (out, _) = decode_bytes(LocationKind::Header, &raw);
        assert_eq!(out.as_ptr(), raw.as_ptr());
    }

    #[test]
    fn escape_left_after_three_rounds_is_ambiguous() {
        let amb = |s: &'static [u8]| decode_bytes(LocationKind::Path, &Bytes::from_static(s)).1;
        assert!(amb(b"%25252527"), "%27 left");
        assert!(!amb(b"%252527"), "decoded in three rounds");
        assert!(!amb(b"%252525zz"), "%zz is no escape");
        assert!(!amb(b"%41%42"));
    }

    #[test]
    fn never_longer_than_input() {
        for s in [&b"%%%"[..], b"\\u00e9", b"\\ud83d\\ude00", b"+%2"] {
            for k in LocationKind::ALL {
                assert!(d(k, s).len() <= s.len());
            }
        }
    }
}
