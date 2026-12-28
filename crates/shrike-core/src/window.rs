//! Windowing and tokens: how the ML engine cuts a field into model inputs
//! (spec 9.1 step 4, spec 9.2).
//!
//! Defined by contract C6 (`dev-docs/contracts/model-bundle.md`, "Tokens"
//! and "Windowing"), bundle format 1. The training pipeline runs the same
//! functions through the Python bindings (spec 10.1), and the golden vectors
//! in `testdata/windowing/` pin them for both.
//!
//! A field's **decoded** bytes are cut into windows of [`WINDOW_BYTES`]
//! starting every [`WINDOW_STRIDE`] bytes; of a field with more than
//! [`MAX_WINDOWS_PER_FIELD`] windows only the first [`WINDOW_HEAD`] and the
//! last [`WINDOW_TAIL`] are used. Each used window becomes a sequence of
//! exactly [`SEQUENCE_LENGTH`] tokens: the field's location class token, the
//! window's bytes, then [`PADDING_TOKEN`] up to the end.
//!
//! Windowing runs on fields the [prefilter](crate::prefilter) did not
//! clear; [`windows`] itself does not apply the prefilter.
//!
//! **Bundle format 2** (field-aware input, `dev-docs/ml/field-aware-input.md`;
//! it lands in C6 only if arm N1 passes) uses the same windows and puts the
//! field's [`NameSlot`] before the value: [`Window::tokens_v2`] gives
//! [`SEQUENCE_LENGTH_V2`] tokens, the class token, the 32-position name
//! slot (padding on the left, the name's bytes right-aligned), the
//! [`SEPARATOR_TOKEN`], then the window's bytes and padding as in format 1.
//! Format 1 ([`Window::tokens`] and its constants) is unchanged.
//!
//! ```
//! use shrike_core::LocationKind;
//! use shrike_core::prefilter::prefilter_clears;
//! use shrike_core::window::{self, PADDING_TOKEN};
//!
//! let value = b"1' OR 1=1--";
//! assert!(!prefilter_clears(value));
//! let seqs: Vec<_> = window::windows(value)
//!     .map(|w| w.tokens(LocationKind::Query))
//!     .collect();
//! assert_eq!(seqs.len(), 1);
//! assert_eq!(seqs[0][0], 257); // location class of `query` (id 1)
//! assert_eq!(seqs[0][1], u16::from(b'1'));
//! assert_eq!(seqs[0][1 + value.len()], PADDING_TOKEN);
//! ```

use std::iter::FusedIterator;

use crate::normalised::LocationKind;

/// The length of a full window, in bytes.
pub const WINDOW_BYTES: usize = 256;
/// The distance between the starts of consecutive windows, in bytes.
/// Consecutive windows overlap by `WINDOW_BYTES - WINDOW_STRIDE` (64) bytes.
pub const WINDOW_STRIDE: usize = 192;
/// The most windows used for one field.
pub const MAX_WINDOWS_PER_FIELD: usize = 8;
/// Windows used from the head of a field that has more than
/// [`MAX_WINDOWS_PER_FIELD`].
pub const WINDOW_HEAD: usize = 4;
/// Windows used from the tail of a field that has more than
/// [`MAX_WINDOWS_PER_FIELD`].
pub const WINDOW_TAIL: usize = 4;

/// The length of every token sequence: the location class token and
/// [`WINDOW_BYTES`] byte or padding tokens.
pub const SEQUENCE_LENGTH: usize = 1 + WINDOW_BYTES;
/// The number of token ids: 256 bytes, 16 location classes, padding.
pub const VOCABULARY_SIZE: u16 = 273;
/// The token of location class 0. Class `c` is token
/// `LOCATION_CLASS_BASE + c`.
pub const LOCATION_CLASS_BASE: u16 = 256;
/// The number of location classes (and their tokens). Classes from the
/// number of [`LocationKind`]s up are reserved for future kinds.
pub const LOCATION_CLASS_COUNT: u16 = 16;
/// The padding token.
pub const PADDING_TOKEN: u16 = 272;

/// One model input: [`SEQUENCE_LENGTH`] token ids, each below
/// [`VOCABULARY_SIZE`].
pub type Sequence = [u16; SEQUENCE_LENGTH];

/// The bundle formats whose token layout this module builds: 1
/// ([`Window::tokens`]) and 2 ([`Window::tokens_v2`]).
pub const BUNDLE_FORMATS: [u32; 2] = [1, 2];
/// Positions of the name slot in a format-2 sequence.
pub const NAME_SLOT: usize = 32;
/// The token between the name slot and the value bytes (format 2).
pub const SEPARATOR_TOKEN: u16 = 273;
/// The length of a format-2 token sequence: the class token, the name
/// slot, the separator and [`WINDOW_BYTES`] byte or padding tokens.
pub const SEQUENCE_LENGTH_V2: usize = 1 + NAME_SLOT + 1 + WINDOW_BYTES;
/// The number of token ids in format 2: format 1's and the separator.
pub const VOCABULARY_SIZE_V2: u16 = 274;

/// One format-2 model input: [`SEQUENCE_LENGTH_V2`] token ids, each below
/// [`VOCABULARY_SIZE_V2`].
pub type SequenceV2 = [u16; SEQUENCE_LENGTH_V2];

/// The name bytes a format-2 window carries for a field: at most
/// [`NAME_SLOT`] bytes, built from the field's kind and C5 name by one rule,
/// so that the engine and the training pipeline (through the Python
/// bindings) give the same model input.
///
/// - `query`, `form`, `cookie`, `multipart`, `multipart_filename` and
///   `json` (the full path, such as `user.tags[0]`): the name's bytes as
///   they are.
/// - `header`: the name with ASCII `A`-`Z` lowercased, nothing else.
/// - `path`, `body_raw` and the name kinds (`query_name`, `form_name`,
///   `cookie_name`, `json_name`, `multipart_name`): empty. A name kind's
///   value already is the name.
///
/// A name longer than [`NAME_SLOT`] keeps its **last** [`NAME_SLOT`] bytes,
/// after lowercasing, cut on bytes (not characters). Bytes need not be
/// UTF-8.
///
/// ```
/// use shrike_core::LocationKind;
/// use shrike_core::window::NameSlot;
///
/// assert_eq!(NameSlot::new(LocationKind::Header, b"X-Forwarded-For").as_bytes(), b"x-forwarded-for");
/// assert_eq!(NameSlot::new(LocationKind::QueryName, b"cmd").as_bytes(), b"");
/// let long = NameSlot::new(LocationKind::Json, b"order.customer.addresses[0].street.line1");
/// assert_eq!(long.as_bytes(), b"stomer.addresses[0].street.line1");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NameSlot {
    bytes: [u8; NAME_SLOT],
    len: u8,
}

impl NameSlot {
    /// The empty slot (all padding).
    pub const EMPTY: NameSlot = NameSlot {
        bytes: [0; NAME_SLOT],
        len: 0,
    };

    /// The slot of a field of `kind` named `name` (its C5 name).
    pub fn new(kind: LocationKind, name: &[u8]) -> NameSlot {
        use LocationKind as K;
        let lowercase = match kind {
            K::Query | K::Form | K::Cookie | K::Multipart | K::MultipartFilename | K::Json => false,
            K::Header => true,
            K::Path
            | K::BodyRaw
            | K::QueryName
            | K::FormName
            | K::CookieName
            | K::JsonName
            | K::MultipartName => return NameSlot::EMPTY,
        };
        // Lowercasing keeps the length, so cutting after it is cutting
        // before it.
        let tail = &name[name.len().saturating_sub(NAME_SLOT)..];
        let mut slot = NameSlot::EMPTY;
        for (out, &b) in slot.bytes.iter_mut().zip(tail) {
            *out = if lowercase { b.to_ascii_lowercase() } else { b };
        }
        slot.len = tail.len() as u8;
        slot
    }

    /// The slot's bytes (0 to [`NAME_SLOT`]).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The slot as its [`NAME_SLOT`] tokens: padding on the left, then the
    /// bytes, so the name's last byte is next to the separator.
    pub fn tokens(&self) -> [u16; NAME_SLOT] {
        let mut out = [PADDING_TOKEN; NAME_SLOT];
        let bytes = self.as_bytes();
        for (slot, &b) in out[NAME_SLOT - bytes.len()..].iter_mut().zip(bytes) {
            *slot = u16::from(b);
        }
        out
    }
}

/// Prints the length only: names come from requests (spec 6.9).
impl std::fmt::Debug for NameSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameSlot").field("len", &self.len).finish()
    }
}

// The layout is consistent, and every kind has a class token (C6 B3).
const _: () = {
    assert!(VOCABULARY_SIZE == 256 + LOCATION_CLASS_COUNT + 1);
    assert!(PADDING_TOKEN == LOCATION_CLASS_BASE + LOCATION_CLASS_COUNT);
    assert!(LocationKind::ALL.len() <= LOCATION_CLASS_COUNT as usize);
    assert!(WINDOW_HEAD + WINDOW_TAIL == MAX_WINDOWS_PER_FIELD);
    assert!(WINDOW_STRIDE <= WINDOW_BYTES);
    // Format 2 adds exactly the separator after format 1's tokens.
    assert!(SEPARATOR_TOKEN == VOCABULARY_SIZE);
    assert!(VOCABULARY_SIZE_V2 == VOCABULARY_SIZE + 1);
    assert!(NAME_SLOT <= u8::MAX as usize);
};

/// The location class token of fields of `kind`: `256 +` the kind's id
/// ([`LocationKind::as_u8`]).
const fn location_token(kind: LocationKind) -> u16 {
    LOCATION_CLASS_BASE + kind.as_u8() as u16
}

/// The number of windows a value of `len` bytes is cut into, before the head
/// and tail selection: 0 for an empty value, 1 up to [`WINDOW_BYTES`],
/// otherwise `1 + ceil((len - 256) / 192)`.
const fn window_count(len: usize) -> usize {
    if len == 0 {
        0
    } else if len <= WINDOW_BYTES {
        1
    } else {
        1 + (len - WINDOW_BYTES).div_ceil(WINDOW_STRIDE)
    }
}

/// The windows of a field with the decoded value `decoded` that the model
/// scores, in order: all of them when there are at most
/// [`MAX_WINDOWS_PER_FIELD`], else the first [`WINDOW_HEAD`] and the last
/// [`WINDOW_TAIL`]. None for an empty value.
///
/// Does not allocate; the work is bounded by the number of windows used,
/// whatever the value's length.
pub fn windows(decoded: &[u8]) -> Windows<'_> {
    Windows {
        value: decoded,
        total: window_count(decoded.len()),
        next: 0,
    }
}

/// One window of a field: a slice of 1 to [`WINDOW_BYTES`] bytes of its
/// decoded value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window<'a> {
    start: usize,
    bytes: &'a [u8],
}

impl<'a> Window<'a> {
    /// The offset of the window's first byte in the decoded value (a
    /// multiple of [`WINDOW_STRIDE`]).
    pub const fn start(&self) -> usize {
        self.start
    }

    /// The window's bytes (1 to [`WINDOW_BYTES`]).
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The window as the model's input for a field of `kind`: the location
    /// class token, the bytes as their values, then padding.
    pub fn tokens(&self, kind: LocationKind) -> Sequence {
        let mut out = [PADDING_TOKEN; SEQUENCE_LENGTH];
        out[0] = location_token(kind);
        for (slot, &byte) in out[1..].iter_mut().zip(self.bytes) {
            *slot = u16::from(byte);
        }
        out
    }

    /// The window as a format-2 model input for a field of `kind` with
    /// `name`: the location class token, the name slot's tokens, the
    /// separator, the bytes as their values, then padding.
    pub fn tokens_v2(&self, kind: LocationKind, name: &NameSlot) -> SequenceV2 {
        let mut out = [PADDING_TOKEN; SEQUENCE_LENGTH_V2];
        out[0] = location_token(kind);
        out[1..=NAME_SLOT].copy_from_slice(&name.tokens());
        out[NAME_SLOT + 1] = SEPARATOR_TOKEN;
        for (slot, &byte) in out[NAME_SLOT + 2..].iter_mut().zip(self.bytes) {
            *slot = u16::from(byte);
        }
        out
    }
}

/// The windows of a field the model scores; see [`windows`].
#[derive(Debug, Clone)]
pub struct Windows<'a> {
    value: &'a [u8],
    /// Windows before selection.
    total: usize,
    /// The next selected position to yield (positions are
    /// `0..min(total, 8)`).
    next: usize,
}

impl<'a> Windows<'a> {
    /// The number of windows of the field before the head and tail
    /// selection: 0 for an empty value, 1 up to [`WINDOW_BYTES`], otherwise
    /// `1 + ceil((len - 256) / 192)`.
    pub const fn total(&self) -> usize {
        self.total
    }

    /// The number of windows used: `min(total, 8)`.
    const fn used(&self) -> usize {
        if self.total < MAX_WINDOWS_PER_FIELD {
            self.total
        } else {
            MAX_WINDOWS_PER_FIELD
        }
    }

    /// The window at selected position `pos` (`pos < min(total, 8)`).
    fn at(&self, pos: usize) -> Window<'a> {
        let index = if self.total <= MAX_WINDOWS_PER_FIELD || pos < WINDOW_HEAD {
            pos
        } else {
            self.total - MAX_WINDOWS_PER_FIELD + pos
        };
        let start = index * WINDOW_STRIDE;
        let end = self.value.len().min(start.saturating_add(WINDOW_BYTES));
        // `start < len` for every selected window, so this is never empty.
        let bytes = self.value.get(start..end).unwrap_or_default();
        debug_assert!(!bytes.is_empty(), "a window is 1 to 256 bytes");
        Window { start, bytes }
    }
}

impl<'a> Iterator for Windows<'a> {
    type Item = Window<'a>;

    fn next(&mut self) -> Option<Window<'a>> {
        if self.next >= self.used() {
            return None;
        }
        let w = self.at(self.next);
        self.next += 1;
        Some(w)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.used() - self.next;
        (n, Some(n))
    }
}

impl ExactSizeIterator for Windows<'_> {}
impl FusedIterator for Windows<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(value: &[u8]) -> Vec<(usize, usize)> {
        windows(value)
            .map(|w| (w.start(), w.start() + w.bytes().len()))
            .collect()
    }

    #[test]
    fn counts_at_edge_lengths() {
        for (len, n) in [
            (0, 0),
            (1, 1),
            (256, 1),
            (257, 2),
            (448, 2),
            (449, 3),
            (640, 3),
            (641, 4),
            (1600, 8),
            (1601, 9),
            (1792, 9),
            (1793, 10),
            (65_536, 341),
        ] {
            assert_eq!(window_count(len), n, "len {len}");
        }
    }

    #[test]
    fn huge_lengths_do_not_overflow() {
        assert_eq!(
            window_count(usize::MAX),
            1 + (usize::MAX - 256).div_ceil(192)
        );
    }

    #[test]
    fn ranges_at_edge_lengths() {
        let v = vec![b'x'; 70_000];
        assert_eq!(ranges(&v[..0]), []);
        assert_eq!(ranges(&v[..1]), [(0, 1)]);
        assert_eq!(ranges(&v[..256]), [(0, 256)]);
        assert_eq!(ranges(&v[..257]), [(0, 256), (192, 257)]);
        assert_eq!(ranges(&v[..448]), [(0, 256), (192, 448)]);
        assert_eq!(ranges(&v[..449]), [(0, 256), (192, 448), (384, 449)]);
        assert_eq!(
            ranges(&v[..1600]),
            [
                (0, 256),
                (192, 448),
                (384, 640),
                (576, 832),
                (768, 1024),
                (960, 1216),
                (1152, 1408),
                (1344, 1600)
            ]
        );
        assert_eq!(
            ranges(&v[..1601]),
            [
                (0, 256),
                (192, 448),
                (384, 640),
                (576, 832),
                (960, 1216),
                (1152, 1408),
                (1344, 1600),
                (1536, 1601)
            ]
        );
        assert_eq!(
            ranges(&v[..65_536]),
            [
                (0, 256),
                (192, 448),
                (384, 640),
                (576, 832),
                (64_704, 64_960),
                (64_896, 65_152),
                (65_088, 65_344),
                (65_280, 65_536)
            ]
        );
    }

    /// Invariants of C6 "Windowing" for every length up to a few full
    /// head-and-tail selections.
    #[test]
    fn invariants_for_all_lengths() {
        let v: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        for len in 0..=v.len() {
            let value = &v[..len];
            let all = windows(value);
            let n = window_count(len);
            assert_eq!(all.total(), n);
            assert_eq!(all.len(), n.min(MAX_WINDOWS_PER_FIELD));
            let ws: Vec<_> = all.collect();
            for (k, w) in ws.iter().enumerate() {
                let index = w.start() / WINDOW_STRIDE;
                assert_eq!(w.start() % WINDOW_STRIDE, 0);
                assert!(!w.bytes().is_empty() && w.bytes().len() <= WINDOW_BYTES);
                assert_eq!(w.bytes(), &value[w.start()..w.start() + w.bytes().len()]);
                // Only the last window of the field may be short.
                if index + 1 < n {
                    assert_eq!(w.bytes().len(), WINDOW_BYTES);
                } else {
                    assert_eq!(w.start() + w.bytes().len(), len);
                    if n > 1 {
                        assert!(w.bytes().len() > WINDOW_BYTES - WINDOW_STRIDE);
                    }
                }
                let want = if n <= 8 || k < 4 { k } else { n - 8 + k };
                assert_eq!(index, want, "len {len} window {k}");
            }
            if n > 0 && n <= MAX_WINDOWS_PER_FIELD {
                // Every byte is in a window.
                assert_eq!(ws[0].start(), 0);
                assert_eq!(ws[n - 1].start() + ws[n - 1].bytes().len(), len);
                for pair in ws.windows(2) {
                    assert_eq!(pair[1].start(), pair[0].start() + WINDOW_STRIDE);
                }
            }
        }
    }

    #[test]
    fn iterator_is_fused_and_exact() {
        let v = [b'a'; 2000];
        let mut it = windows(&v);
        assert_eq!(it.size_hint(), (8, Some(8)));
        assert_eq!(it.total(), 11);
        assert_eq!(it.next().map(|w| w.start()), Some(0));
        assert_eq!(it.len(), 7);
        let rest: Vec<_> = it.by_ref().map(|w| w.start() / WINDOW_STRIDE).collect();
        assert_eq!(rest, [1, 2, 3, 7, 8, 9, 10]);
        assert_eq!(it.len(), 0);
        assert!(it.next().is_none());
        assert!(it.next().is_none());
        assert!(windows(b"").next().is_none());
        assert_eq!(windows(b"").total(), 0);
    }

    #[test]
    fn location_tokens() {
        for kind in LocationKind::ALL {
            assert_eq!(location_token(kind), 256 + u16::from(kind.as_u8()));
            assert!(location_token(kind) < PADDING_TOKEN);
        }
        assert_eq!(location_token(LocationKind::Path), 256);
        assert_eq!(location_token(LocationKind::MultipartFilename), 269);
    }

    #[test]
    fn tokens_are_class_bytes_padding() {
        let all: Vec<u8> = (0..=255).collect();
        let w = windows(&all).next().unwrap();
        let t = w.tokens(LocationKind::Header);
        assert_eq!(t[0], 259);
        for (i, &tok) in t[1..].iter().enumerate() {
            assert_eq!(tok, i as u16);
        }

        let w = windows(b"ab").next().unwrap();
        let t = w.tokens(LocationKind::Path);
        assert_eq!(&t[..3], &[256, 97, 98]);
        assert!(t[3..].iter().all(|&tok| tok == PADDING_TOKEN));

        let v = [0xffu8; 1601];
        for w in windows(&v) {
            let t = w.tokens(LocationKind::BodyRaw);
            assert!(t.iter().all(|&tok| tok < VOCABULARY_SIZE));
            let pad = t.iter().filter(|&&tok| tok == PADDING_TOKEN).count();
            assert_eq!(pad, WINDOW_BYTES - w.bytes().len());
        }
    }

    #[test]
    fn name_slot_by_kind() {
        use LocationKind as K;
        let name = b"Mixed-Case.Name";
        for k in LocationKind::ALL {
            let slot = NameSlot::new(k, name);
            let want: &[u8] = match k {
                K::Query | K::Form | K::Cookie | K::Multipart | K::MultipartFilename | K::Json => {
                    name
                }
                K::Header => b"mixed-case.name",
                _ => b"",
            };
            assert_eq!(slot.as_bytes(), want, "{}", k.as_str());
        }
        // The last 32 bytes, after lowercasing; bytes, not characters; only
        // ASCII letters change.
        let long: Vec<u8> = (0..40u8).map(|i| b'A' + i % 26).collect();
        let slot = NameSlot::new(LocationKind::Header, &long);
        assert_eq!(slot.as_bytes(), long[8..].to_ascii_lowercase());
        let slot = NameSlot::new(LocationKind::Query, &long);
        assert_eq!(slot.as_bytes(), &long[8..]);
        let odd = [b'n', 0xff, 0xfe, 0xc3, 0x89];
        assert_eq!(NameSlot::new(LocationKind::Header, &odd).as_bytes(), &odd);
        let exact = [b'Q'; NAME_SLOT];
        assert_eq!(NameSlot::new(LocationKind::Form, &exact).as_bytes(), &exact);
        assert_eq!(NameSlot::new(LocationKind::Form, b"").as_bytes(), b"");
        assert_eq!(
            format!("{:?}", NameSlot::new(LocationKind::Form, b"secret")),
            "NameSlot { len: 6 }"
        );
    }

    #[test]
    fn tokens_v2_layout() {
        let w = windows(b"ab").next().unwrap();
        let t = w.tokens_v2(
            LocationKind::Query,
            &NameSlot::new(LocationKind::Query, b"id"),
        );
        assert_eq!(t.len(), 290);
        assert_eq!(t[0], 257);
        assert!(t[1..31].iter().all(|&tok| tok == PADDING_TOKEN));
        assert_eq!(&t[31..36], &[105, 100, SEPARATOR_TOKEN, 97, 98]);
        assert!(t[36..].iter().all(|&tok| tok == PADDING_TOKEN));

        // An empty slot is all padding; a full one has no padding.
        let t = w.tokens_v2(LocationKind::Path, &NameSlot::EMPTY);
        assert!(t[1..=NAME_SLOT].iter().all(|&tok| tok == PADDING_TOKEN));
        let full = NameSlot::new(LocationKind::Cookie, &[0u8; 40]);
        let t = w.tokens_v2(LocationKind::Cookie, &full);
        assert!(t[1..=NAME_SLOT].iter().all(|&tok| tok == 0));
        assert_eq!(t[NAME_SLOT + 1], SEPARATOR_TOKEN);

        // The value part is format 1's after the class token, and every id
        // is in the format-2 vocabulary.
        let v = [0xffu8; 1601];
        for w in windows(&v) {
            let t1 = w.tokens(LocationKind::BodyRaw);
            let t2 = w.tokens_v2(
                LocationKind::BodyRaw,
                &NameSlot::new(LocationKind::Header, b"\xff"),
            );
            assert_eq!(t2[0], t1[0]);
            assert_eq!(&t2[NAME_SLOT + 2..], &t1[1..]);
            assert!(t2.iter().all(|&tok| tok < VOCABULARY_SIZE_V2));
        }
    }
}
