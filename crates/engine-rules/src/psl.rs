//! The public suffix list (<https://publicsuffix.org/>), for R1: which
//! hosts are public names, and which registrable domain (eTLD+1) a host
//! belongs to (decision 0015).
//!
//! The list is data under MPL-2.0 and is never compiled in. The daemon
//! reads it at run time, unmodified, from the first of [`SEARCH_PATHS`]
//! that holds a valid list: the system's copy (Debian and Ubuntu package
//! `publicsuffix`, Fedora `publicsuffix-list`), then the pinned copy the
//! Shrike package installs (`third_party/publicsuffix/` in the source tree).
//! Without a valid list, R1 flags nothing (fail open, #202).
//!
//! Matching follows the list's published algorithm: the longest matching
//! rule wins, an exception rule (`!`) beats every other rule, and a host
//! no rule matches has the implicit rule `*` (its last label is the public
//! suffix). Rules in Unicode are matched in their ASCII (punycode) form,
//! the form hosts take on the wire.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// Where the daemon looks for the list, in order.
pub const SEARCH_PATHS: [&str; 2] = [
    "/usr/share/publicsuffix/public_suffix_list.dat",
    "/usr/share/shrike/public_suffix_list.dat",
];

/// The largest list file read (the list is about 350 KB).
pub const MAX_LIST_BYTES: usize = 4 << 20;

/// The fewest rules a valid list holds; a shorter file is not the list.
pub const MIN_RULES: usize = 1_000;

/// A parsed public suffix list.
#[derive(Clone)]
pub struct PublicSuffixList {
    rules: HashSet<String>,
    wildcards: HashSet<String>,
    exceptions: HashSet<String>,
    /// The `// VERSION:` line of the file, when it has one.
    version: Option<String>,
    /// The `// COMMIT:` line of the file, when it has one.
    commit: Option<String>,
}

impl std::fmt::Debug for PublicSuffixList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicSuffixList")
            .field("rules", &self.len())
            .field("version", &self.version)
            .field("commit", &self.commit)
            .finish()
    }
}

/// Why a file is not a usable list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListError(pub String);

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The list a loaded engine uses, and where it came from.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The list.
    pub list: Arc<PublicSuffixList>,
    /// The file it was read from.
    pub path: PathBuf,
}

/// What [`system`] found: the list, or why every path failed.
pub type SystemList = Result<Loaded, Vec<(PathBuf, ListError)>>;

/// The list of the first of [`SEARCH_PATHS`] that holds a valid one, read
/// once per process. A list that is installed later is used after a
/// restart.
pub fn system() -> &'static SystemList {
    static LIST: OnceLock<SystemList> = OnceLock::new();
    LIST.get_or_init(|| load_first(&SEARCH_PATHS.map(Path::new)))
}

/// The list of the first of `paths` that holds a valid one.
pub fn load_first(paths: &[&Path]) -> SystemList {
    let mut errors = Vec::new();
    for path in paths {
        match read(path) {
            Ok(list) => {
                return Ok(Loaded {
                    list: Arc::new(list),
                    path: path.to_path_buf(),
                });
            }
            Err(e) => errors.push((path.to_path_buf(), e)),
        }
    }
    Err(errors)
}

/// Reads and parses one list file.
pub fn read(path: &Path) -> Result<PublicSuffixList, ListError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| ListError(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(MAX_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ListError(e.to_string()))?;
    if bytes.len() > MAX_LIST_BYTES {
        return Err(ListError(format!(
            "larger than {MAX_LIST_BYTES} bytes, not the public suffix list"
        )));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ListError("not UTF-8".into()))?;
    PublicSuffixList::parse(text)
}

/// How a host's public suffix was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Suffix {
    /// Labels in the public suffix.
    labels: usize,
    /// Whether a rule of the list matched (not the implicit `*`).
    listed: bool,
}

impl PublicSuffixList {
    /// Parses the list's text format: one rule per line, the first word of
    /// the line; `//` starts a comment line.
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let mut list = PublicSuffixList {
            rules: HashSet::new(),
            wildcards: HashSet::new(),
            exceptions: HashSet::new(),
            version: None,
            commit: None,
        };
        for line in text.lines() {
            let line = line.trim();
            if let Some(comment) = line.strip_prefix("//") {
                let comment = comment.trim();
                if let Some(v) = comment.strip_prefix("VERSION:") {
                    list.version.get_or_insert_with(|| v.trim().to_owned());
                } else if let Some(c) = comment.strip_prefix("COMMIT:") {
                    list.commit.get_or_insert_with(|| c.trim().to_owned());
                }
                continue;
            }
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            let (set, rule) = if let Some(r) = rule.strip_prefix('!') {
                (&mut list.exceptions, r)
            } else if let Some(r) = rule.strip_prefix("*.") {
                (&mut list.wildcards, r)
            } else {
                (&mut list.rules, rule)
            };
            if let Some(ascii) = to_ascii(rule) {
                set.insert(ascii);
            }
        }
        if list.len() < MIN_RULES || !list.rules.contains("com") {
            return Err(ListError(format!(
                "{} rules and no rule `com`: not the public suffix list",
                list.len()
            )));
        }
        Ok(list)
    }

    /// The number of rules.
    pub fn len(&self) -> usize {
        self.rules.len() + self.wildcards.len() + self.exceptions.len()
    }

    /// Whether the list has no rules (never true for a parsed list).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file's `// VERSION:` line, such as `2026-12-23_14-22-00_UTC`.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The file's `// COMMIT:` line: the list repository's commit.
    pub fn commit(&self) -> Option<&str> {
        self.commit.as_deref()
    }

    /// The public suffix of `host` (lower-case ASCII, no trailing dot).
    fn suffix(&self, host: &str) -> Suffix {
        let labels: Vec<&str> = host.split('.').collect();
        let n = labels.len();
        let mut best = Suffix {
            labels: 1,
            listed: false,
        };
        for k in 1..=n {
            let candidate = labels[n - k..].join(".");
            if self.exceptions.contains(&candidate) {
                // An exception's suffix is the rule minus its first label.
                return Suffix {
                    labels: k - 1,
                    listed: true,
                };
            }
            if self.rules.contains(&candidate) {
                best = Suffix {
                    labels: k,
                    listed: true,
                };
            }
            if k < n && self.wildcards.contains(&candidate) {
                best = Suffix {
                    labels: k + 1,
                    listed: true,
                };
            }
        }
        best
    }

    /// The registrable domain (eTLD+1) of a host name: the public suffix
    /// and one label more. `None` when the host is itself a public suffix.
    /// `host` is lower-case ASCII without a trailing dot ([`normalise_host`]).
    pub fn registrable_domain<'h>(&self, host: &'h str) -> Option<&'h str> {
        let s = self.suffix(host);
        let labels = host.split('.').count();
        if labels <= s.labels {
            return None;
        }
        let skip = labels - s.labels - 1;
        let start = host
            .match_indices('.')
            .nth(skip.wrapping_sub(1))
            .map_or(0, |(i, _)| i + 1);
        Some(if skip == 0 { host } else { &host[start..] })
    }

    /// Whether a host name is a public name: it lies under a suffix the
    /// list names (not only the implicit `*`), with a label of its own. So
    /// `shop.example.com` is public, while `shop.test`, `localhost` and
    /// `com` are not.
    pub fn is_public_name(&self, host: &str) -> bool {
        let s = self.suffix(host);
        s.listed && host.split('.').count() > s.labels
    }
}

/// A host name in the form the list matches: lower case, without a
/// trailing dot, each non-ASCII label in punycode (`xn--`). `None` for an
/// empty name, an empty label, or one that cannot be encoded.
pub fn normalise_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    to_ascii(host)
}

fn to_ascii(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    for (i, label) in name.split('.').enumerate() {
        if label.is_empty() {
            return None;
        }
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            out.push_str(&label.to_ascii_lowercase());
        } else {
            out.push_str("xn--");
            out.push_str(&punycode(&label.to_lowercase())?);
        }
    }
    Some(out)
}

/// Punycode (RFC 3492) of one label.
fn punycode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
        delta /= if first { DAMP } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + SKEW)
    }
    fn digit(d: u32) -> char {
        (if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }) as char
    }
    let chars: Vec<u32> = input.chars().map(u32::from).collect();
    let mut out: String = input.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (handled as usize) < chars.len() {
        let m = *chars.iter().filter(|&&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in &chars {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> PublicSuffixList {
        let mut text =
            String::from("// VERSION: test\n// COMMIT: abc\ncom\nuk\nco.uk\n*.ck\n!www.ck\nрф\n");
        for i in 0..MIN_RULES {
            text.push_str(&format!("filler{i}\n"));
        }
        PublicSuffixList::parse(&text).unwrap()
    }

    #[test]
    fn punycode_matches_rfc_3492() {
        assert_eq!(punycode("рф").as_deref(), Some("p1ai"));
        assert_eq!(punycode("bücher").as_deref(), Some("bcher-kva"));
        assert_eq!(punycode("例え").as_deref(), Some("r8jz45g"));
        assert_eq!(
            normalise_host("Bücher.Example.").as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(normalise_host(""), None);
        assert_eq!(normalise_host("a..b"), None);
    }

    #[test]
    fn registrable_domains_and_public_names() {
        let l = small();
        assert_eq!(l.version(), Some("test"));
        assert_eq!(l.commit(), Some("abc"));
        assert_eq!(l.registrable_domain("a.b.example.com"), Some("example.com"));
        assert_eq!(l.registrable_domain("example.com"), Some("example.com"));
        assert_eq!(l.registrable_domain("com"), None);
        assert_eq!(l.registrable_domain("x.shop.co.uk"), Some("shop.co.uk"));
        assert_eq!(l.registrable_domain("a.b.foo.ck"), Some("b.foo.ck"));
        assert_eq!(l.registrable_domain("a.www.ck"), Some("www.ck"));
        assert_eq!(
            l.registrable_domain("xn--80a.xn--p1ai"),
            Some("xn--80a.xn--p1ai")
        );
        // The implicit `*`: an unlisted top-level label is a suffix too.
        assert_eq!(l.registrable_domain("api.shop.test"), Some("shop.test"));
        assert_eq!(l.registrable_domain("localhost"), None);
        assert!(l.is_public_name("shop.example.com"));
        assert!(l.is_public_name("www.ck"));
        assert!(l.is_public_name("xn--80a.xn--p1ai"));
        assert!(!l.is_public_name("com"));
        assert!(!l.is_public_name("foo.ck"));
        assert!(!l.is_public_name("shop.test"));
        assert!(!l.is_public_name("localhost"));
        assert!(!l.is_public_name("intranet"));
    }

    #[test]
    fn a_file_that_is_not_the_list_is_refused() {
        assert!(PublicSuffixList::parse("com\nnet\n").is_err());
        assert!(PublicSuffixList::parse("").is_err());
        let missing = load_first(&[Path::new("/nonexistent/public_suffix_list.dat")]);
        assert_eq!(missing.unwrap_err().len(), 1);
    }
}
