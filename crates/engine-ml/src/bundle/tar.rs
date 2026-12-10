//! A strict reader of the bundle's ustar archive (contract C6, "Tar layout",
//! rules 1 to 4).
//!
//! General tar libraries accept base-256 sizes, pax headers and archives that
//! stop at the first zero block, so the rules are enforced here over the
//! bytes, in memory. Nothing is ever written to disk.

use super::{BundleError, Code};

const BLOCK: usize = 512;

/// The four entries of a bundle, in order (C6 B1).
pub const NAMES: [&str; 4] = [
    "manifest.json",
    "model.onnx",
    "vectors.jsonl",
    "MODEL_CARD.md",
];

/// The four files of a bundle, borrowed from its bytes.
#[derive(Debug, Clone, Copy)]
pub struct Entries<'a> {
    /// `manifest.json`.
    pub manifest: &'a [u8],
    /// `model.onnx`.
    pub model: &'a [u8],
    /// `vectors.jsonl`.
    pub vectors: &'a [u8],
    /// `MODEL_CARD.md`.
    pub model_card: &'a [u8],
}

fn err(detail: impl Into<String>) -> BundleError {
    BundleError::new(Code::Tar, detail)
}

/// Parses an octal ASCII field: optional leading spaces, octal digits, then
/// NUL or space terminators only. GNU base-256 (high bit set) is refused.
fn octal(field: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    let start = i;
    let mut n: u64 = 0;
    while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
        n = n.checked_mul(8)?.checked_add(u64::from(field[i] - b'0'))?;
        i += 1;
    }
    if i == start || !field[i..].iter().all(|&b| b == 0 || b == b' ') {
        return None;
    }
    Some(n)
}

/// Reads the four entries and checks tar rules 1 to 4.
pub fn read(bytes: &[u8]) -> Result<Entries<'_>, BundleError> {
    if !bytes.len().is_multiple_of(BLOCK) {
        return Err(err(format!(
            "the archive is {} bytes, not a multiple of 512",
            bytes.len()
        )));
    }
    let mut files: [&[u8]; 4] = [&[]; 4];
    let mut pos = 0;
    for (i, expected) in NAMES.iter().enumerate() {
        let n = i + 1;
        let Some(h) = bytes.get(pos..pos + BLOCK) else {
            return Err(err(format!(
                "the archive ends after {i} entries, expected 4"
            )));
        };
        if h.iter().all(|&b| b == 0) {
            return Err(err(format!(
                "the archive ends after {i} entries, expected 4"
            )));
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(k, &b)| {
                if (148..156).contains(&k) {
                    32
                } else {
                    u64::from(b)
                }
            })
            .sum();
        if octal(&h[148..156]) != Some(sum) {
            return Err(err(format!("entry {n} has an invalid header checksum")));
        }
        if &h[257..263] != b"ustar\0" || &h[263..265] != b"00" {
            return Err(err(format!(
                "entry {n} is not a POSIX ustar header (magic \"ustar\\0\", version \"00\")"
            )));
        }
        let typeflag = h[156];
        if typeflag != b'0' {
            return Err(err(format!(
                "entry {n} has type {:?}, only regular files (type 0) are allowed",
                char::from(typeflag)
            )));
        }
        let name_field = &h[0..100];
        let name_len = name_field.iter().position(|&b| b == 0).unwrap_or(100);
        let (name, rest) = name_field.split_at(name_len);
        if name != expected.as_bytes() || rest.iter().any(|&b| b != 0) {
            return Err(err(format!(
                "entry {n} is {:?}, expected {expected:?}",
                String::from_utf8_lossy(name)
                    .chars()
                    .take(100)
                    .collect::<String>()
            )));
        }
        if h[345..500].iter().any(|&b| b != 0) {
            return Err(err(format!(
                "entry {n} ({expected}) has a non-empty ustar prefix field"
            )));
        }
        let Some(size) = octal(&h[124..136]) else {
            return Err(err(format!(
                "entry {n} ({expected}) has a size field that is not octal ASCII"
            )));
        };
        let start = pos + BLOCK;
        let end = usize::try_from(size)
            .ok()
            .and_then(|s| start.checked_add(s))
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| {
                err(format!(
                    "entry {n} ({expected}) is {size} bytes, more than the archive holds"
                ))
            })?;
        let padded = end.next_multiple_of(BLOCK);
        if bytes[end..padded].iter().any(|&b| b != 0) {
            return Err(err(format!(
                "entry {n} ({expected}) is followed by non-zero padding"
            )));
        }
        files[i] = &bytes[start..end];
        pos = padded;
    }
    let tail = &bytes[pos..];
    if tail.len() < 2 * BLOCK {
        return Err(err(
            "the archive does not end with two zero blocks after the fourth entry",
        ));
    }
    if tail.iter().any(|&b| b != 0) {
        return Err(err(
            "the archive holds more than four entries or non-zero bytes after its end",
        ));
    }
    Ok(Entries {
        manifest: files[0],
        model: files[1],
        vectors: files[2],
        model_card: files[3],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_fields() {
        assert_eq!(octal(b"00000001750\0"), Some(1000));
        assert_eq!(octal(b"  1750 \0\0\0\0\0"), Some(1000));
        assert_eq!(octal(b"0001750\0"), Some(1000));
        assert_eq!(octal(b"\0\0\0\0"), None);
        assert_eq!(octal(b"0001758\0"), None);
        assert_eq!(octal(b"17 50\0"), None);
        assert_eq!(octal(b"\x80\0\0\0\0\0\0\0\0\0\0\x05"), None);
        assert_eq!(octal(b"77777777777777777777777"), None);
    }

    #[test]
    fn short_and_empty_inputs() {
        assert_eq!(read(b"").unwrap_err().code, Code::Tar);
        assert_eq!(read(&[0u8; 100]).unwrap_err().code, Code::Tar);
        assert_eq!(read(&[0u8; 2048]).unwrap_err().code, Code::Tar);
    }
}
