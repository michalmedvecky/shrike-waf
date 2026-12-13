//! The prefilter: which fields the ML engine clears without scoring (spec 9.1
//! step 2).
//!
//! Defined by contract C6 (`dev-docs/contracts/model-bundle.md`, "Prefilter
//! version"). The training pipeline runs the same function through the
//! Python bindings (spec 10.1), so a model is trained on exactly the fields
//! the engine scores.
//!
//! A model bundle records the prefilter version its training data was
//! prefiltered with, and the engine applies exactly that version to the
//! traffic it scores with the bundle ([`Prefilter::from_version`]). Every
//! version stays in the code for as long as bundles that use it are
//! supported, so a new version never invalidates a released bundle.
//!
//! - **Version 1**: the value rule ([`prefilter_clears`]) for every field.
//! - **Version 2** (issue #114): version 1, and in addition a `path` whose
//!   segments are all plain ([`path_is_plain`]). Every other kind is
//!   handled exactly as in version 1.

use crate::LocationKind;

/// The newest prefilter version: the one new training data is prefiltered
/// with.
///
/// Raised on any change to which fields the prefilter clears; the previous
/// versions stay selectable through [`Prefilter`]. Model bundles record the
/// version their training data was prefiltered with, and an engine refuses a
/// bundle whose version it does not support (spec 9.3, contract C6).
pub const PREFILTER_VERSION: u32 = Prefilter::NEWEST.version();

/// The longest value, in bytes, the prefilter can clear. A longer value is
/// always scored.
const PREFILTER_MAX_BYTES: usize = 256;

/// One version of the prefilter rule (contract C6, "Prefilter version").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Prefilter {
    /// Version 1: [`prefilter_clears`] on every field, whatever its kind.
    V1,
    /// Version 2: version 1, and a `path` field that [`path_is_plain`].
    V2,
}

impl Prefilter {
    /// Every supported version, oldest first.
    pub const ALL: [Prefilter; 2] = [Prefilter::V1, Prefilter::V2];

    /// The newest version ([`PREFILTER_VERSION`]).
    pub const NEWEST: Prefilter = Prefilter::V2;

    /// The version with the number `version`, if this code supports it.
    ///
    /// ```
    /// use shrike_core::prefilter::Prefilter;
    ///
    /// assert_eq!(Prefilter::from_version(1), Some(Prefilter::V1));
    /// assert_eq!(Prefilter::from_version(2), Some(Prefilter::V2));
    /// assert_eq!(Prefilter::from_version(3), None);
    /// ```
    pub const fn from_version(version: u32) -> Option<Prefilter> {
        match version {
            1 => Some(Prefilter::V1),
            2 => Some(Prefilter::V2),
            _ => None,
        }
    }

    /// The version's number, as model bundles record it.
    pub const fn version(self) -> u32 {
        match self {
            Prefilter::V1 => 1,
            Prefilter::V2 => 2,
        }
    }

    /// Whether this version clears a field of `kind` with the decoded value
    /// `decoded`, so that it is not scored.
    ///
    /// Every version clears at least what version 1 clears. Reads at most
    /// 256 bytes and never allocates.
    ///
    /// ```
    /// use shrike_core::LocationKind;
    /// use shrike_core::prefilter::Prefilter;
    ///
    /// let path = LocationKind::Path;
    /// assert!(!Prefilter::V1.clears(path, b"/ocs/v2.php/cloud/user"));
    /// assert!(Prefilter::V2.clears(path, b"/ocs/v2.php/cloud/user"));
    /// assert!(!Prefilter::V2.clears(path, b"/a/../etc/passwd"));
    /// assert!(!Prefilter::V2.clears(path, b"/x;id"));
    /// // Only the path is split into segments.
    /// assert!(!Prefilter::V2.clears(LocationKind::Query, b"/ocs/v2.php"));
    /// ```
    pub fn clears(self, kind: LocationKind, decoded: &[u8]) -> bool {
        match self {
            Prefilter::V1 => prefilter_clears(decoded),
            Prefilter::V2 => {
                prefilter_clears(decoded) || (kind == LocationKind::Path && path_is_plain(decoded))
            }
        }
    }
}

/// The value rule: whether the prefilter clears a field with the decoded
/// value `decoded`, so that it is not scored. This is all of prefilter
/// version 1, and version 2 for every field but the path; callers that know
/// the field's kind use [`Prefilter::clears`].
///
/// True if and only if `decoded` is empty, or it is at most 256 bytes
/// long, every byte is an ASCII letter, an ASCII
/// digit or one of `_ - . , @ :`, and it does not contain `..`. The rule
/// does not depend on the field's kind or name. Values with whitespace or
/// any byte at or above 0x80 are always scored.
///
/// Reads at most 256 bytes and never allocates.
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

/// Whether a decoded path is made of plain segments only (prefilter version
/// 2, issue #114).
///
/// True if and only if `decoded` is at most 256 bytes long, starts with `/`,
/// and every segment between two slashes, and after the last one, is plain:
///
/// - not empty, except after the last slash (so `/` and `/a/` are plain,
///   `//a` and `/a//b` are not);
/// - every byte an ASCII letter, an ASCII digit or one of `_ - . , @`: the
///   value rule's set without `:`;
/// - neither its first nor its last byte is `.` (no dot segments, no hidden
///   files such as `/.env`, no trailing dots such as `/index.php.`), and it
///   does not contain `..`;
/// - it does not contain `@@` (`@@version`, an SQL server variable, is an
///   error-based injection fingerprint; one `@`, as in an e-mail address,
///   is plain).
///
/// The rule reads decoded bytes (C5): `%2f` and `%252f` have become `/`
/// and split segments, even though a backend that keeps encoded slashes
/// sees one segment there. Version 1 never saw the raw bytes either.
///
/// So a path with a percent sign (an escape left after decoding), a
/// backslash, whitespace, a control byte, a byte at or above 0x80 (overlong
/// UTF-8 such as `C0 AE`), a quote, `;`, `|`, `$`, `<`, `+`, `=`, `~` or any
/// other metacharacter, a dot segment, an empty segment or more than 256
/// bytes is never plain. Absolute-form targets (`http://host/a`) and `*` are
/// not plain either.
///
/// Reads at most 256 bytes and never allocates.
///
/// ```
/// use shrike_core::prefilter::path_is_plain;
///
/// assert!(path_is_plain(b"/"));
/// assert!(path_is_plain(b"/remote.php/dav/files/alice@example.com/"));
/// assert!(!path_is_plain(b"/a/%2e%2e/b"));
/// assert!(!path_is_plain(b"/.git/config"));
/// assert!(!path_is_plain(b"//etc/passwd"));
/// assert!(!path_is_plain(b"/c:/windows/win.ini"));
/// assert!(!path_is_plain(b"/products/@@version"));
/// ```
pub fn path_is_plain(decoded: &[u8]) -> bool {
    let Some((&b'/', rest)) = decoded.split_first() else {
        return false;
    };
    if decoded.len() > PREFILTER_MAX_BYTES {
        return false;
    }
    let mut segments = rest.split(|&b| b == b'/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        if segment.is_empty() {
            if last {
                break;
            }
            return false;
        }
        if !segment_is_plain(segment) {
            return false;
        }
    }
    true
}

/// One non-empty path segment of [`path_is_plain`].
fn segment_is_plain(segment: &[u8]) -> bool {
    if segment.first() == Some(&b'.') || segment.last() == Some(&b'.') {
        return false;
    }
    let mut previous = 0u8;
    for &byte in segment {
        if byte == b':' || !is_plain(byte) {
            return false;
        }
        if (byte == b'.' || byte == b'@') && byte == previous {
            return false;
        }
        previous = byte;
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
    fn versions() {
        assert_eq!(PREFILTER_VERSION, 2);
        for (i, p) in Prefilter::ALL.into_iter().enumerate() {
            assert_eq!(p.version() as usize, i + 1);
            assert_eq!(Prefilter::from_version(p.version()), Some(p));
        }
        assert_eq!(Prefilter::from_version(0), None);
        assert_eq!(Prefilter::from_version(3), None);
        assert_eq!(Prefilter::NEWEST, *Prefilter::ALL.last().unwrap());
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
        for p in Prefilter::ALL {
            for k in LocationKind::ALL {
                assert!(p.clears(k, b""), "{p:?} {k:?}");
            }
        }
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

    /// Version 1 never looks at the kind; version 2 differs from it only on
    /// the path.
    #[test]
    fn version_2_changes_only_the_path() {
        let values: [&[u8]; 8] = [
            b"/ocs/v2.php/cloud/user",
            b"/",
            b"/a/b/",
            b"v1.2.3",
            b"/a/../b",
            b"1' OR 1=1--",
            b"",
            b"/x;id",
        ];
        for v in values {
            let v1 = prefilter_clears(v);
            for k in LocationKind::ALL {
                assert_eq!(Prefilter::V1.clears(k, v), v1, "{k:?} {v:?}");
                if k != LocationKind::Path {
                    assert_eq!(Prefilter::V2.clears(k, v), v1, "{k:?} {v:?}");
                }
            }
            // Version 2 clears at least what version 1 clears.
            assert!(!v1 || Prefilter::V2.clears(LocationKind::Path, v), "{v:?}");
        }
    }

    #[test]
    fn plain_paths() {
        for v in [
            &b"/"[..],
            b"/index.php",
            b"/ocs/v2.php/cloud/user",
            b"/apps/activity/",
            b"/remote.php/dav/files/alice@example.com/Photos/a_b-c,d.jpg",
            b"/v1.2.3/x",
            b"/a.b.c",
            b"/@evil.example",
            b"/a@b@c",
        ] {
            assert!(path_is_plain(v), "{v:?}");
            assert!(Prefilter::V2.clears(LocationKind::Path, v), "{v:?}");
        }
    }

    /// What issue #114 asks to keep scoring: traversal, encodings the
    /// normaliser leaves, injection metacharacters, unusual shapes and
    /// lengths.
    #[test]
    fn suspicious_paths_are_scored() {
        for v in [
            // Traversal and dot segments, as the normaliser leaves them
            // visible (C5 "Path").
            &b"/a/../etc/passwd"[..],
            b"/..",
            b"/a/..",
            b"/a/./b",
            b"/.",
            b"/a..b/c",
            b"/a/b..",
            b"/..;/admin",
            b"/a\\..\\b",
            b"/tmui/login.jsp/..;/tmui/locallb/workspace/fileRead.jsp",
            // Hidden files and trailing dots.
            b"/.env",
            b"/.git/config",
            b"/.well-known/caldav",
            b"/index.php.",
            b"/a./b",
            // Escapes left after three rounds, %u escapes, overlong UTF-8,
            // NUL (C5 "Residuals").
            b"/a/%2e%2e/b",
            b"/%u002e%u002e/x",
            b"/a/\xc0\xae\xc0\xae/b",
            b"/a/..\x00/b",
            b"/index.php\x00.jpg",
            b"/caf\xc3\xa9",
            // Empty segments and odd starts.
            b"//",
            b"//etc/passwd",
            b"/a//b",
            b"a/b",
            b"*",
            b"http://evil.example/a",
            b"/https://www.example.com/x",
            b"/c:/windows/win.ini",
            b"/file.asp::$DATA",
            // Injection metacharacters.
            b"/x;id",
            b"/x|id",
            b"/x`id`",
            b"/$(id)",
            b"/${jndi:ldap://x}",
            b"/a'or'1'='1",
            b"/a\"b",
            b"/<script>",
            b"/{{7*7}}",
            b"/a b",
            b"/a\tb",
            b"/a\r\nSet-Cookie:x",
            b"/a+b",
            b"/a=b",
            b"/a&b",
            b"/~root",
            b"/a#b",
            b"/a?b",
            b"/a!b",
            b"/a(b)",
            b"/a[0]",
            b"/a%b",
            b"/+CSCOE+/saml/sp/acs",
            // An SQL server variable.
            b"/products/@@version",
            b"/@@",
            b"/a@@b/c",
        ] {
            assert!(!path_is_plain(v), "{v:?}");
            assert!(!Prefilter::V2.clears(LocationKind::Path, v), "{v:?}");
        }
    }

    #[test]
    fn path_length_limit() {
        let mut v = b"/".to_vec();
        v.extend([b'a'; 255]);
        assert!(path_is_plain(&v));
        v.push(b'a');
        assert!(!path_is_plain(&v));
        let mut v = Vec::new();
        for _ in 0..64 {
            v.extend(b"/abc");
        }
        assert_eq!(v.len(), 256);
        assert!(path_is_plain(&v));
        v.push(b'/');
        assert!(!path_is_plain(&v));
        assert!(!path_is_plain(&[b'/'; 100_000]));
    }

    /// A segment is plain if and only if each byte is in the set without
    /// `:`, checked for every byte value in the middle of a segment (a `/`
    /// there only splits it in two plain segments).
    #[test]
    fn segment_byte_set() {
        for byte in 0..=u8::MAX {
            let want = byte.is_ascii_alphanumeric() || b"_-.,@/".contains(&byte);
            assert_eq!(
                path_is_plain(&[b'/', b'a', byte, b'a']),
                want,
                "byte {byte:#04x}"
            );
        }
    }
}
