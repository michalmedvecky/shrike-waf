//! The prefilter: which fields the ML engine clears without scoring (spec 9.1
//! step 2).
//!
//! Defined by contract C6 (`dev-docs/contracts/model-bundle.md`, "Prefilter
//! version"). The training pipeline runs the same function through the
//! Python bindings (spec 10.1), so a model is trained on exactly the fields
//! the engine scores.

/// The version of the prefilter rule.
///
/// Raised on any change to which fields [`prefilter_clears`] clears. Model
/// bundles record the version their training data was prefiltered with, and
/// an engine refuses a bundle whose version differs (spec 9.3, contract C6).
/// Version 1 is the rule of spec 9.1 step 2 on decoded bytes, nothing more.
pub const PREFILTER_VERSION: u32 = 1;

/// The longest value, in bytes, the prefilter can clear (other than by being
/// empty). A longer value is always scored.
pub const PREFILTER_MAX_BYTES: usize = 256;

/// Whether the prefilter clears a field with the decoded value `decoded`, so
/// that it is not scored (prefilter version 1).
///
/// True if and only if `decoded` is empty, or it is at most
/// [`PREFILTER_MAX_BYTES`] long, every byte is an ASCII letter, an ASCII
/// digit or one of `_ - . , @ :`, and it does not contain `..`. The rule
/// does not depend on the field's kind or name. Values with whitespace or
/// any byte at or above 0x80 are always scored.
///
/// Reads at most [`PREFILTER_MAX_BYTES`] bytes and never allocates.
///
/// ```
/// use shrike_core::prefilter::prefilter_clears;
///
/// assert!(prefilter_clears(b""));
/// assert!(prefilter_clears(b"alice@example.com"));
/// assert!(!prefilter_clears(b"../etc/passwd"));
/// assert!(!prefilter_clears(b"1' OR 1=1--"));
/// assert!(!prefilter_clears(b"two words"));
/// ```
pub fn prefilter_clears(decoded: &[u8]) -> bool {
    if decoded.len() > PREFILTER_MAX_BYTES {
        return false;
    }
    let mut previous_dot = false;
    for &byte in decoded {
        if !is_plain(byte) {
            return false;
        }
        let dot = byte == b'.';
        if dot && previous_dot {
            return false;
        }
        previous_dot = dot;
    }
    true
}

/// Whether `byte` is in the prefilter's byte set.
const fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b',' | b'@' | b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_one() {
        assert_eq!(PREFILTER_VERSION, 1);
    }

    #[test]
    fn byte_set_is_exactly_the_spec_one() {
        for byte in 0..=u8::MAX {
            let want = byte.is_ascii_uppercase()
                || byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || b"_-.,@:".contains(&byte);
            assert_eq!(prefilter_clears(&[byte]), want, "byte {byte:#04x}");
            assert_eq!(is_plain(byte), want, "byte {byte:#04x}");
        }
    }

    #[test]
    fn empty_is_cleared() {
        assert!(prefilter_clears(b""));
    }

    #[test]
    fn dot_dot_is_scored() {
        assert!(prefilter_clears(b"."));
        assert!(prefilter_clears(b"a.b.c"));
        assert!(prefilter_clears(b".a."));
        assert!(!prefilter_clears(b".."));
        assert!(!prefilter_clears(b"a..b"));
        assert!(!prefilter_clears(b"a..."));
        assert!(!prefilter_clears(b"..a"));
    }

    #[test]
    fn length_limit() {
        assert!(prefilter_clears(&[b'a'; 255]));
        assert!(prefilter_clears(&[b'a'; 256]));
        assert!(!prefilter_clears(&[b'a'; 257]));
        assert!(!prefilter_clears(&[b'a'; 100_000]));
    }

    #[test]
    fn whitespace_and_high_bytes_are_scored() {
        for v in [
            &b"a b"[..],
            b"a\tb",
            b"a\nb",
            b"a\rb",
            b"\xc3\xa9",
            b"a\x00",
        ] {
            assert!(!prefilter_clears(v), "{v:?}");
        }
    }

    #[test]
    fn typical_values() {
        for v in [
            &b"alice@example.com"[..],
            b"en-US,en",
            b"12:30:00",
            b"session_id",
            b"v1.2.3",
        ] {
            assert!(prefilter_clears(v), "{v:?}");
        }
        for v in [
            &b"/login"[..],
            b"1' OR 1=1--",
            b"<script>",
            b"a=b",
            b"a+b",
            b"a%20b",
            b"text/html;q=0.9",
        ] {
            assert!(!prefilter_clears(v), "{v:?}");
        }
    }
}
