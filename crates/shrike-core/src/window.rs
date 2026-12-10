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

// The layout is consistent, and every kind has a class token (C6 B3).
const _: () = {
    assert!(VOCABULARY_SIZE == 256 + LOCATION_CLASS_COUNT + 1);
    assert!(PADDING_TOKEN == LOCATION_CLASS_BASE + LOCATION_CLASS_COUNT);
    assert!(LocationKind::ALL.len() <= LOCATION_CLASS_COUNT as usize);
    assert!(WINDOW_HEAD + WINDOW_TAIL == MAX_WINDOWS_PER_FIELD);
    assert!(WINDOW_STRIDE <= WINDOW_BYTES);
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
}
