//! R1, redirect and fetch parameters: decision 0015's recommended variant,
//! as decision 0019 adopts it (#202).
//!
//! - **Where:** a `query`, `form`, `json` or `multipart` value whose
//!   parameter name is one of the 19 of [`NAMES`]. The name is the last key
//!   segment of the field's name ([`last_segment`]), compared ignoring ASCII
//!   case.
//! - **Internal:** the value is a URL to a loopback, private, link-local or
//!   cloud metadata host, or a URL with a non-web scheme ([`NON_WEB_SCHEMES`]).
//!   Flagged only when the request's own `Host` is public: a global IP
//!   address, or a name under a suffix the public suffix list names. On an
//!   intranet host, private targets are normal.
//! - **External:** the value is an absolute URL whose host is on another
//!   registrable domain (eTLD+1) than the request's `Host`. Flagged in every
//!   name except `url`. A URL to an internal host is never external: it is
//!   internal or nothing.
//! - **Host:** the request's own `Host` header as the connector passes it
//!   (behind a reverse proxy, the proxy's upstream `Host`), never
//!   `X-Forwarded-Host` (#202). Without a `Host`, the authority of an
//!   absolute-form target.
//! - **Host as a client reads it:** a URL's host is percent-decoded once,
//!   then mapped as IDNA (UTS #46) maps it for the forms that matter here:
//!   fullwidth ASCII (`ｌｏｃａｌｈｏｓｔ`), the ideographic and fullwidth
//!   dots (`127。0。0。1`), circled letters and digits, and the code points
//!   UTS #46 ignores (soft hyphen, zero-width space). A host that is then
//!   not a valid host name for a client (a `/`, `@`, `%` and the like) is
//!   not a URL a client follows, and is not flagged (#265).
//! - **No list, no R1:** without the public suffix list no host is public
//!   and no registrable domain is known, so R1 flags nothing (fail open).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use shrike_core::{Field, LocationKind, Request};

use crate::psl::{PublicSuffixList, normalise_host};

/// The 19 redirect and fetch parameter names of the Open Redirect page of
/// PayloadsAllTheThings (decision 0015), compared ignoring ASCII case.
pub const NAMES: [&str; 19] = [
    "checkout_url",
    "continue",
    "dest",
    "destination",
    "go",
    "image_url",
    "next",
    "redir",
    "redirect_uri",
    "redirect_url",
    "redirect",
    "return_path",
    "return_to",
    "return",
    "returnTo",
    "rurl",
    "target",
    "url",
    "view",
];

/// The one name where an external URL is normal (a commenter's website, an
/// oEmbed target): only the internal check applies to it (0015 variant C).
pub const EXTERNAL_EXEMPT: &str = "url";

/// Schemes that are not the web's: a value with one of them in a redirect
/// or fetch parameter is internal whatever its host.
pub const NON_WEB_SCHEMES: [&str; 16] = [
    "file",
    "gopher",
    "dict",
    "ldap",
    "ldaps",
    "php",
    "phar",
    "data",
    "javascript",
    "vbscript",
    "jar",
    "netdoc",
    "tftp",
    "ftp",
    "sftp",
    "expect",
];

/// Host names of cloud metadata services (besides their addresses, which
/// are link-local or listed in [`is_internal_v4`]).
pub const METADATA_NAMES: [&str; 2] = ["metadata.google.internal", "metadata"];

/// What R1 found in one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// An internal, metadata or non-web-scheme URL.
    Internal,
    /// An absolute URL to another site.
    External,
}

/// The last key segment of a parameter name (decision 0015): split at `.`
/// and `[`, strip a trailing `]` from each segment, drop empty and
/// all-digit segments (array indexes), and keep the last one. So `a.b[0]`,
/// `a[b][]` and `a[0].b` give `b`.
pub fn last_segment(name: &[u8]) -> &[u8] {
    name.split(|&b| b == b'.' || b == b'[')
        .map(|s| s.strip_suffix(b"]").unwrap_or(s))
        .rfind(|s| !s.is_empty() && !s.iter().all(u8::is_ascii_digit))
        .unwrap_or(b"")
}

/// Whether a value field's name makes it an R1 parameter, and whether the
/// external check applies to it.
fn parameter(f: &Field) -> Option<bool> {
    if !matches!(
        f.kind,
        LocationKind::Query | LocationKind::Form | LocationKind::Json | LocationKind::Multipart
    ) {
        return None;
    }
    let name = last_segment(&f.name);
    NAMES
        .iter()
        .any(|n| n.as_bytes().eq_ignore_ascii_case(name))
        .then(|| !EXTERNAL_EXEMPT.as_bytes().eq_ignore_ascii_case(name))
}

/// A host as R1 compares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// An IPv4 or IPv6 address (IPv4-mapped IPv6 as IPv4).
    V4(Ipv4Addr),
    /// An IPv6 address.
    V6(Ipv6Addr),
    /// A host name: lower-case ASCII, no trailing dot, punycode labels.
    Name(String),
}

impl Host {
    /// Parses a host as it appears in a URL or a `Host` header, without a
    /// port: `[v6]`, an IPv4 address in any form a browser accepts
    /// (`127.1`, `0x7f000001`, `2130706433`, `0177.0.0.1`), or a name.
    pub fn parse(host: &[u8]) -> Option<Host> {
        if let Some(inner) = host.strip_prefix(b"[").and_then(|h| h.strip_suffix(b"]")) {
            let text = std::str::from_utf8(inner).ok()?;
            let text = text.split('%').next().unwrap_or(text);
            let v6: Ipv6Addr = text.parse().ok()?;
            return Some(match embedded_ipv4(v6) {
                Some(v4) => Host::V4(v4),
                None => Host::V6(v6),
            });
        }
        let text = std::str::from_utf8(host).ok()?;
        let name = normalise_host(&map_host(text))?;
        if let Some(v4) = parse_ipv4(&name) {
            return Some(Host::V4(v4));
        }
        Some(Host::Name(name))
    }

    /// A loopback, private, link-local, unspecified or cloud metadata host.
    pub fn is_internal(&self) -> bool {
        match self {
            Host::V4(a) => is_internal_v4(*a),
            Host::V6(a) => is_internal_v6(*a),
            Host::Name(n) => {
                n == "localhost"
                    || n.ends_with(".localhost")
                    || METADATA_NAMES.contains(&n.as_str())
            }
        }
    }

    /// A public host: a global address, or a public name by the list.
    pub fn is_public(&self, psl: &PublicSuffixList) -> bool {
        match self {
            Host::V4(a) => is_global_v4(*a),
            Host::V6(a) => is_global_v6(*a),
            Host::Name(n) => psl.is_public_name(n),
        }
    }

    /// The site a host belongs to: its registrable domain, or the host
    /// itself for an address or a host that is a public suffix.
    pub fn site(&self, psl: &PublicSuffixList) -> String {
        match self {
            Host::V4(a) => a.to_string(),
            Host::V6(a) => a.to_string(),
            Host::Name(n) => psl.registrable_domain(n).unwrap_or(n).to_owned(),
        }
    }
}

/// A URL's host as a client reads it: an IPv6 literal as written; any other
/// host percent-decoded once and mapped ([`map_host`]). `None` when the
/// result is not UTF-8 or holds a code point a client refuses in a host
/// (WHATWG URL's forbidden domain code points), so the client would not
/// follow the URL.
fn url_host(raw: &[u8]) -> Option<Host> {
    if raw.starts_with(b"[") {
        return Host::parse(raw);
    }
    let decoded = percent_decode(raw);
    let mapped = map_host(std::str::from_utf8(&decoded).ok()?);
    let forbidden = |c: char| {
        c.is_ascii_control()
            || matches!(
                c,
                ' ' | '#' | '%' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
            )
    };
    if mapped.is_empty() || mapped.chars().any(forbidden) {
        return None;
    }
    Host::parse(mapped.as_bytes())
}

/// Percent-decodes once; a `%` not followed by two hex digits stays.
fn percent_decode(b: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// The subset of the IDNA mapping (UTS #46) that turns look-alike forms
/// into ASCII host names and addresses: fullwidth ASCII (U+FF01 to U+FF5E),
/// the dots U+3002, U+FF0E and U+FF61, circled letters (U+24B6 to U+24E9)
/// and digits (U+2460 to U+2468, U+24EA), and the ignored code points
/// U+00AD, U+200B, U+2060, U+FEFF and U+FE00 to U+FE0F, which are dropped.
/// Letters come out lower case.
fn map_host(host: &str) -> String {
    let mut out = String::with_capacity(host.len());
    for c in host.chars() {
        let u = c as u32;
        let mapped = match u {
            0xFF01..=0xFF5E => char::from_u32(u - 0xFF01 + 0x21),
            // U+FF0E, the fullwidth full stop, is in the range above.
            0x3002 | 0xFF61 => Some('.'),
            0x24B6..=0x24CF => char::from_u32(u - 0x24B6 + u32::from(b'a')),
            0x24D0..=0x24E9 => char::from_u32(u - 0x24D0 + u32::from(b'a')),
            0x2460..=0x2468 => char::from_u32(u - 0x2460 + u32::from(b'1')),
            0x24EA => Some('0'),
            0x00AD | 0x200B | 0x2060 | 0xFEFF | 0xFE00..=0xFE0F => None,
            _ => Some(c),
        };
        if let Some(m) = mapped {
            out.push(m.to_ascii_lowercase());
        }
    }
    out
}

/// The IPv4 address an IPv6 address carries: IPv4-mapped (`::ffff:a.b.c.d`),
/// IPv4-compatible (`::a.b.c.d`, not `::` or `::1`) and NAT64
/// (`64:ff9b::/96`) reach that IPv4 host.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4];
    let compatible = s[..6] == [0; 6] && u32::from(tail) > 1;
    (nat64 || compatible).then_some(tail)
}

/// IPv4 in WHATWG URL form: one to four dot-separated parts in decimal,
/// octal (`0` prefix) or hex (`0x`), the last part filling the remaining
/// bytes. `None` when the name is not an address.
fn parse_ipv4(name: &str) -> Option<Ipv4Addr> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let parts: Vec<&str> = name.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for p in &parts {
        let (digits, radix) = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X"))
        {
            (h, 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        let n = if digits.is_empty() {
            0
        } else {
            u64::from_str_radix(digits, radix).ok()?
        };
        numbers.push(n);
    }
    let last = numbers.pop()?;
    if numbers.iter().any(|&n| n > 255) || last >= 1u64 << (8 * (4 - numbers.len())) {
        return None;
    }
    let mut v = last;
    for (i, n) in numbers.iter().enumerate() {
        v += n << (8 * (3 - i));
    }
    Some(Ipv4Addr::from(u32::try_from(v).ok()?))
}

/// Loopback, `0.0.0.0/8`, private (RFC 1918), link-local (which holds the
/// `169.254.169.254` metadata address) and Alibaba Cloud's metadata
/// address `100.100.100.200`.
pub fn is_internal_v4(a: Ipv4Addr) -> bool {
    a.is_loopback()
        || a.octets()[0] == 0
        || a.is_private()
        || a.is_link_local()
        || a == Ipv4Addr::new(100, 100, 100, 200)
}

/// Loopback, unspecified, unique local (`fc00::/7`, which holds AWS's
/// `fd00:ec2::254`) and link-local (`fe80::/10`).
pub fn is_internal_v6(a: Ipv6Addr) -> bool {
    let s = a.segments()[0];
    a.is_loopback() || a.is_unspecified() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
}

/// An address reachable on the internet: none of the special-purpose
/// ranges of RFC 6890 and its successors.
pub fn is_global_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    !(is_internal_v4(a)
        || (o0 == 100 && (o1 & 0xc0) == 64) // shared address space
        || (o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2)) // protocol assignments, TEST-NET-1
        || (o0 == 198 && (o1 & 0xfe) == 18) // benchmarking
        || (o0 == 198 && o1 == 51 && o2 == 100) // TEST-NET-2
        || (o0 == 203 && o1 == 0 && o2 == 113) // TEST-NET-3
        || o0 >= 224) // multicast, reserved, broadcast
}

/// A global unicast address (`2000::/3`) outside the documentation prefix.
pub fn is_global_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// The request's own host: the first `Host` header, else the authority of
/// an absolute-form target. The port is dropped.
pub fn request_host(request: &Request) -> Option<Host> {
    let raw = request
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(b"host"))
        .map(|h| h.value.as_ref())
        .or_else(|| {
            let t = request.target.as_ref();
            let scheme = t.iter().position(|&b| b == b':')?;
            let rest = t[scheme..].strip_prefix(b"://")?;
            let end = rest
                .iter()
                .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(rest.len());
            Some(&rest[..end])
        })?;
    let raw = trim(raw);
    let raw = raw
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(raw, |i| &raw[i + 1..]);
    Host::parse(strip_port(raw))
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &b[start..end]
}

fn strip_port(host: &[u8]) -> &[u8] {
    if host.starts_with(b"[") {
        return match host.iter().position(|&b| b == b']') {
            Some(end) => &host[..=end],
            None => host,
        };
    }
    match host.iter().rposition(|&b| b == b':') {
        Some(colon) if host[colon + 1..].iter().all(u8::is_ascii_digit) => &host[..colon],
        _ => host,
    }
}

/// A URL value: where its host is, or that its scheme is not the web's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Url {
    /// A non-web scheme, with its byte range in the value.
    NonWeb(Range<usize>),
    /// An absolute (`http://`, `https://`) or protocol-relative (`//`)
    /// URL, with its host and the host's byte range in the value.
    Absolute(Host, Range<usize>),
}

/// Reads a value as a URL the way a browser or an HTTP client would follow
/// it: leading spaces and control characters are skipped, tabs and line
/// breaks are ignored, `\` counts as `/` after the scheme, and userinfo and
/// port are dropped. Only the web schemes, no scheme (`//host`) and the
/// non-web schemes count; any other value is not a URL here.
fn url(value: &[u8]) -> Option<Url> {
    // Byte offsets of the bytes a browser keeps.
    let kept: Vec<usize> = (0..value.len())
        .skip_while(|&i| value[i] <= b' ')
        .filter(|&i| !matches!(value[i], b'\t' | b'\n' | b'\r'))
        .collect();
    let at = |k: usize| value[kept[k]];
    let mut k = 0;
    // The scheme.
    let mut scheme_end = None;
    if kept
        .first()
        .is_some_and(|&i| value[i].is_ascii_alphabetic())
    {
        let mut j = 1;
        while j < kept.len()
            && (at(j).is_ascii_alphanumeric() || matches!(at(j), b'+' | b'-' | b'.'))
        {
            j += 1;
        }
        if j < kept.len() && at(j) == b':' {
            scheme_end = Some(j);
        }
    }
    if let Some(end) = scheme_end {
        let scheme: Vec<u8> = (0..end).map(|j| at(j).to_ascii_lowercase()).collect();
        if NON_WEB_SCHEMES
            .iter()
            .any(|s| s.as_bytes() == scheme.as_slice())
        {
            return Some(Url::NonWeb(kept[0]..kept[end] + 1));
        }
        if !matches!(scheme.as_slice(), b"http" | b"https") {
            return None;
        }
        k = end + 1;
    }
    let slash = |k: usize| k < kept.len() && matches!(at(k), b'/' | b'\\');
    if scheme_end.is_none() {
        // No scheme: two slashes, either way round (`//`, `/\`, `\\`,
        // `\/`); one slash is a path on the same site.
        if !(slash(k) && slash(k + 1)) {
            return None;
        }
        k += 2;
    }
    // After `http:` or `https:`, any number of slashes, none included: a
    // browser follows `https:evil.com` and `https:/evil.com` to evil.com
    // from a page of the other scheme.
    while slash(k) {
        k += 1;
    }
    // The authority, to the first `/`, `\`, `?` or `#`.
    let start = k;
    while k < kept.len() && !matches!(at(k), b'/' | b'\\' | b'?' | b'#') {
        k += 1;
    }
    let authority: Vec<u8> = (start..k).map(at).collect();
    let host_from = authority
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(0, |i| i + 1);
    let host = strip_port(&authority[host_from..]);
    if host.is_empty() {
        return None;
    }
    let first = kept[start + host_from];
    let last = kept[start + host_from + host.len() - 1];
    Some(Url::Absolute(url_host(host)?, first..last + 1))
}

/// R1 on one field: the kind and the matching bytes, or `None`.
///
/// `host` is the request's own host ([`request_host`]); `psl` the list.
pub fn check(
    f: &Field,
    host: Option<&Host>,
    psl: &PublicSuffixList,
) -> Option<(Kind, Range<usize>)> {
    let external_applies = parameter(f)?;
    let public = host.is_some_and(|h| h.is_public(psl));
    match url(&f.decoded)? {
        Url::NonWeb(range) => public.then_some((Kind::Internal, range)),
        Url::Absolute(target, range) if target.is_internal() => {
            public.then_some((Kind::Internal, range))
        }
        Url::Absolute(target, range) => {
            let own = host?;
            (external_applies && target.site(psl) != own.site(psl))
                .then_some((Kind::External, range))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_segments() {
        for (name, want) in [
            ("next", "next"),
            ("a.b[0]", "b"),
            ("a[b][]", "b"),
            ("a[0].b", "b"),
            ("user[redirect]", "redirect"),
            ("next[]", "next"),
            ("0", ""),
            ("", ""),
        ] {
            assert_eq!(last_segment(name.as_bytes()), want.as_bytes(), "{name}");
        }
    }

    #[test]
    fn ipv4_forms_a_browser_accepts() {
        for (name, want) in [
            ("127.0.0.1", Some([127, 0, 0, 1])),
            ("127.1", Some([127, 0, 0, 1])),
            ("2130706433", Some([127, 0, 0, 1])),
            ("0x7f000001", Some([127, 0, 0, 1])),
            ("0177.0.0.1", Some([127, 0, 0, 1])),
            ("0x7f.1", Some([127, 0, 0, 1])),
            ("169.254.169.254", Some([169, 254, 169, 254])),
            ("256.0.0.1", None),
            ("1.2.3.4.5", None),
            ("example.com", None),
            ("1.2.3.256", None),
        ] {
            assert_eq!(parse_ipv4(name), want.map(Ipv4Addr::from), "{name}");
        }
    }

    /// #265: the host is read as a client reads it, percent-decoded once
    /// and IDNA-mapped, so encoded and look-alike forms of internal hosts
    /// are internal, not another site.
    #[test]
    fn hosts_decoded_and_mapped() {
        let target = |v: &str| match url(v.as_bytes()) {
            Some(Url::Absolute(h, _)) => Some(h),
            _ => None,
        };
        let v4 = |a, b, c, d| Some(Host::V4(Ipv4Addr::new(a, b, c, d)));
        let name = |n: &str| Some(Host::Name(n.to_owned()));
        for (value, want) in [
            ("http://127%2e0%2e0%2e1/", v4(127, 0, 0, 1)),
            (
                "http://%31%36%39.254.169.254/latest/",
                v4(169, 254, 169, 254),
            ),
            (
                "http://%6c%6f%63%61%6c%68%6f%73%74:8080/",
                name("localhost"),
            ),
            ("http://ｌｏｃａｌｈｏｓｔ/", name("localhost")),
            ("http://ＬＯＣＡＬＨＯＳＴ/", name("localhost")),
            ("http://１２７．０．０．１/", v4(127, 0, 0, 1)),
            ("http://127。0。0。1/", v4(127, 0, 0, 1)),
            ("http://169｡254｡169｡254/", v4(169, 254, 169, 254)),
            ("http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ/", name("localhost")),
            ("http://①②⑦.⓪.⓪.①/", v4(127, 0, 0, 1)),
            ("http://⑦⑦.⓪.⓪.①/", v4(77, 0, 0, 1)),
            ("http://local\u{AD}host/", name("localhost")),
            ("http://local%C2%ADhost/", name("localhost")),
            (
                "http://meta\u{200B}data.google.internal/",
                name("metadata.google.internal"),
            ),
            ("http://%E2%93%9Bocalhost/", name("localhost")),
            ("https://evil%2ecom/", name("evil.com")),
            ("https://ｅｖｉｌ．ｃｏｍ/", name("evil.com")),
            ("https://bücher%2Eexample/", name("xn--bcher-kva.example")),
            // Decoded once only: `%252e` is `%2e`, and `%` is refused.
            ("http://127%252e0%252e0%252e1/", None),
            // What a client refuses in a host after decoding.
            ("http://evil%2fx.com/", None),
            ("http://a%40127.0.0.1/", None),
            ("http://127.0.0.1%3a80/", None),
            ("http://evil％2ecom/", None),
            ("http://%ff%fe/", None),
            ("http://%2e/", None),
        ] {
            assert_eq!(target(value), want, "{value}");
        }
        // The request's own Host is mapped too, but not percent-decoded.
        assert_eq!(
            Host::parse("ｓｈｏｐ．ｔｅｓｔ".as_bytes()),
            name("shop.test")
        );
    }

    #[test]
    fn urls_as_a_client_follows_them() {
        let host = |v: &str| match url(v.as_bytes()) {
            Some(Url::Absolute(h, r)) => Some((h, v[r].to_owned())),
            _ => None,
        };
        let name = |n: &str| Host::Name(n.to_owned());
        assert_eq!(
            host("https://evil.com/x"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("//evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("/\\evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("\\\\evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("HTTP://User:pw@Evil.COM:8080/a"),
            Some((name("evil.com"), "Evil.COM".into()))
        );
        assert_eq!(
            host("  ht\ttp://evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("http:///evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("http://[::ffff:127.0.0.1]/"),
            Some((Host::V4(Ipv4Addr::LOCALHOST), "[::ffff:127.0.0.1]".into()))
        );
        assert_eq!(
            host("http://[fd00:ec2::254]/").map(|h| h.0.is_internal()),
            Some(true)
        );
        assert_eq!(host("/local/path"), None);
        assert_eq!(host("evil.com"), None);
        assert_eq!(host("mailto:a@b.c"), None);
        assert_eq!(
            host("https:evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("https:/evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(
            host("http:\\evil.com"),
            Some((name("evil.com"), "evil.com".into()))
        );
        assert_eq!(host("/evil.com"), None);
        assert_eq!(host("http:"), None);
        assert_eq!(
            host("http://[64:ff9b::7f00:1]/").map(|h| h.0),
            Some(Host::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            host("http://[::169.254.169.254]/").map(|h| h.0),
            Some(Host::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );
        assert_eq!(
            host("http://[::1]/").map(|h| h.0),
            Some(Host::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(host("http://"), None);
        assert_eq!(url(b"file:///etc/passwd"), Some(Url::NonWeb(0..5)));
        assert_eq!(url(b" JavaScript:alert(1)"), Some(Url::NonWeb(1..12)));
        assert_eq!(url(b"gopher://127.0.0.1:6379/_"), Some(Url::NonWeb(0..7)));
    }

    #[test]
    fn address_classes() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.100.100.200",
        ] {
            assert!(is_internal_v4(a.parse().unwrap()), "{a}");
            assert!(!is_global_v4(a.parse().unwrap()), "{a}");
        }
        for a in [
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_internal_v4(a.parse().unwrap()), "{a}");
            assert!(!is_global_v4(a.parse().unwrap()), "{a}");
        }
        for a in ["93.184.216.34", "8.8.8.8", "172.32.0.1"] {
            assert!(is_global_v4(a.parse().unwrap()), "{a}");
        }
        for a in ["::1", "::", "fc00::1", "fd00:ec2::254", "fe80::1"] {
            assert!(is_internal_v6(a.parse().unwrap()), "{a}");
            assert!(!is_global_v6(a.parse().unwrap()), "{a}");
        }
        assert!(is_global_v6("2606:4700::1".parse().unwrap()));
        assert!(!is_global_v6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn request_hosts() {
        let req = |target: &str, host: Option<&str>| {
            let mut r = Request::new(
                shrike_core::Bytes::from_static(b"GET"),
                shrike_core::Bytes::copy_from_slice(target.as_bytes()),
                shrike_core::HttpVersion::Http11,
            );
            if let Some(h) = host {
                r.headers.push(shrike_core::Header {
                    name: shrike_core::Bytes::from_static(b"hOsT"),
                    value: shrike_core::Bytes::copy_from_slice(h.as_bytes()),
                });
            }
            request_host(&r)
        };
        let name = |n: &str| Some(Host::Name(n.to_owned()));
        assert_eq!(
            req("/", Some("Shop.Example.com:8443")),
            name("shop.example.com")
        );
        assert_eq!(
            req("/", Some(" shop.example.com. ")),
            name("shop.example.com")
        );
        assert_eq!(
            req("/", Some("[2606:4700::1]:443")),
            Some(Host::V6("2606:4700::1".parse().unwrap()))
        );
        assert_eq!(
            req("/", Some("10.0.0.5:8080")),
            Some(Host::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );
        assert_eq!(
            req("http://a.example.org:81/x", None),
            name("a.example.org")
        );
        assert_eq!(req("/", None), None);
        assert_eq!(req("/", Some("")), None);
    }
}
