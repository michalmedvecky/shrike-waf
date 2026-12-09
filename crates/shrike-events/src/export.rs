//! `shriked events export` (contract C7 "Export"): the events committed in
//! a range, as a directory with `events.jsonl.gz` and `manifest.json`.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::record::Event;
use crate::redact::{UNREDACTED, placeholder};
use crate::store::EventStore;
use crate::time;

/// The export format's version (C7 "Versioning").
pub const FORMAT_VERSION: u32 = 1;
/// Events read per read transaction.
pub const CHUNK: usize = 1000;
/// `--until` defaults to and is clamped to now minus this (C7).
pub const UNTIL_MARGIN_MS: i64 = 60_000;

/// What to export.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// The database file.
    pub db: PathBuf,
    /// The directory to create; it must not exist.
    pub out: PathBuf,
    /// `--since`: commit times at or after (ms since the epoch).
    pub since_ms: Option<i64>,
    /// `--until`: commit times before (ms since the epoch).
    pub until_ms: Option<i64>,
    /// `instance.name`.
    pub instance: String,
    /// The daemon's version.
    pub shriked_version: String,
}

/// `manifest.json` (C7 "Layout").
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Manifest {
    /// Always `shrike-events`.
    pub format: &'static str,
    /// [`FORMAT_VERSION`].
    pub format_version: u32,
    /// When the export was written.
    pub created_at: String,
    /// The daemon's version.
    pub shriked_version: String,
    /// `instance.name`.
    pub instance: String,
    /// The start of the range (commit times).
    pub since: String,
    /// The end of the range, exclusive (commit times).
    pub until: String,
    /// Events in the data file.
    pub event_count: u64,
    /// The distinct normaliser versions of the exported events, ascending.
    pub normaliser_versions: Vec<u32>,
    /// The data file.
    pub data: DataFile,
    /// The redaction placeholder.
    pub redaction: Redaction,
}

/// The data file entry of the manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DataFile {
    /// `events.jsonl.gz`.
    pub file: &'static str,
    /// Its size.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 of the compressed file.
    pub sha256: String,
}

/// The redaction entry of the manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Redaction {
    /// `__redacted_<n>__`.
    pub placeholder: &'static str,
    /// Exported events with the flag `unredacted` (stored while
    /// `events.redaction: none` was set).
    pub unredacted_count: u64,
}

/// Counts and hashes what goes through it.
struct Hashing<W> {
    inner: W,
    hash: Sha256,
    len: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Writes the export. On failure the directory is removed and the error is
/// returned as a message.
pub fn export(opts: &ExportOptions) -> Result<Manifest, String> {
    let now = time::now_ms();
    let latest = now - UNTIL_MARGIN_MS;
    let until = opts.until_ms.map_or(latest, |u| u.min(latest));
    if let Some(s) = opts.since_ms
        && s > until
    {
        return Err(format!(
            "--since {} is after the end of the range {}",
            time::format_ms(s),
            time::format_ms(until)
        ));
    }
    let store = EventStore::open_read_only(&opts.db).map_err(|e| e.to_string())?;
    // `until` is also capped by the store's own commit clock: every later
    // batch commits at the newest `stored_at` plus one or above (the writer
    // keeps `stored_at` increasing), so a chained export misses nothing
    // even if the wall clock steps back after this one (C7 "Export").
    let newest = store
        .newest_stored_at()
        .map_err(|e| format!("reading the event store: {e}"))?;
    let since = opts.since_ms.unwrap_or(0);
    let until = until.min(newest.map_or(since, |n| n + 1).max(since));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out)
        .map_err(|e| format!("cannot create {}: {e}", opts.out.display()))?;
    let result = write_export(&store, opts, until, now);
    if result.is_err() {
        let _ = fs::remove_dir_all(&opts.out);
    }
    result
}

fn write_export(
    store: &EventStore,
    opts: &ExportOptions,
    until: i64,
    now: i64,
) -> Result<Manifest, String> {
    let data_path = opts.out.join("events.jsonl.gz");
    let io_err = |e: io::Error| format!("writing {}: {e}", data_path.display());
    let file = create_file(&data_path).map_err(io_err)?;
    let mut gz = GzEncoder::new(
        Hashing {
            inner: BufWriter::new(file),
            hash: Sha256::new(),
            len: 0,
        },
        Compression::default(),
    );
    let mut count = 0u64;
    let mut unredacted = 0u64;
    let mut versions = BTreeSet::new();
    let mut oldest: Option<i64> = None;
    let mut after: Option<(i64, Vec<u8>)> = None;
    loop {
        let rows = store
            .export_chunk(opts.since_ms, until, after.as_ref(), CHUNK)
            .map_err(|e| format!("reading the event store: {e}"))?;
        let n = rows.len();
        for row in rows {
            oldest.get_or_insert(row.stored_at);
            versions.insert(row.normaliser_version);
            let mut event = row.event;
            if event.flags.iter().any(|f| f == UNREDACTED) {
                unredacted += 1;
            }
            for_export(&mut event);
            let mut line = event.to_json();
            line.push(b'\n');
            gz.write_all(&line).map_err(io_err)?;
            count += 1;
            after = Some((row.stored_at, row.id));
        }
        if n < CHUNK {
            break;
        }
    }
    let mut hashing = gz.finish().map_err(io_err)?;
    hashing.flush().map_err(io_err)?;
    let Hashing { inner, hash, len } = hashing;
    let file = inner.into_inner().map_err(|e| io_err(e.into_error()))?;
    file.sync_all().map_err(io_err)?;
    let sha256 = hash
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let manifest = Manifest {
        format: "shrike-events",
        format_version: FORMAT_VERSION,
        created_at: time::format_ms(now),
        shriked_version: opts.shriked_version.clone(),
        instance: opts.instance.clone(),
        since: time::format_ms(opts.since_ms.or(oldest).unwrap_or(until)),
        until: time::format_ms(until),
        event_count: count,
        normaliser_versions: versions.into_iter().collect(),
        data: DataFile {
            file: "events.jsonl.gz",
            size_bytes: len,
            sha256,
        },
        redaction: Redaction {
            placeholder: "__redacted_<n>__",
            unredacted_count: unredacted,
        },
    };
    // Written last, so its presence means the export is complete.
    let path = opts.out.join("manifest.json");
    let m_err = |e: io::Error| format!("writing {}: {e}", path.display());
    let mut text = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    text.push(b'\n');
    let mut f = create_file(&path).map_err(m_err)?;
    f.write_all(&text).map_err(m_err)?;
    f.sync_all().map_err(m_err)?;
    Ok(manifest)
}

/// The headers whose values carry client addresses, truncated in exports
/// (C7 product owner decision 1, extended on 2026-12-09 by the last six,
/// issue #79). `Forwarded` is handled apart: only its `for=` parameters
/// are client addresses.
const ADDRESS_HEADERS: [&str; 10] = [
    "x-forwarded-for",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-envoy-external-address",
    "x-original-forwarded-for",
    "client-ip",
];

/// What an export changes in a stored event (C7 product owner decisions 1
/// and 4): `client`, `peer` and the addresses in the forwarding headers are
/// truncated to their network, and no finding carries evidence.
pub fn for_export(event: &mut Event) {
    event.client = event.client.map(truncate_socket);
    event.peer = event.peer.map(truncate_socket);
    for h in &mut event.headers {
        let Some(value) = &h.value else { continue };
        if h.name.eq_ignore_ascii_case(b"forwarded") {
            h.value = Some(truncate_forwarded(value));
        } else if ADDRESS_HEADERS
            .iter()
            .any(|n| h.name.eq_ignore_ascii_case(n.as_bytes()))
        {
            h.value = Some(truncate_list(value));
        }
    }
    for d in &mut event.decisions {
        if let Some(decision) = &mut d.decision {
            for f in &mut decision.findings {
                f.evidence = None;
            }
        }
    }
}

/// IPv4 to /24, IPv6 to /48, host bits zeroed; an IPv4-mapped IPv6
/// address is truncated as IPv4. A 6to4 address (`2002::/16`, RFC 3056)
/// carries an IPv4 address in bits 16 to 47, which a /48 cut would keep
/// whole: it is cut after the embedded address's /24 (`2002:AABB:CC00::`).
/// The other embeddings (Teredo, NAT64 `64:ff9b::/96`, `::a.b.c.d`) keep the
/// IPv4 address in the low 32 bits, which the /48 cut zeroes.
pub fn truncate_ip(ip: IpAddr) -> IpAddr {
    let v4 = |a: Ipv4Addr| {
        let [x, y, z, _] = a.octets();
        Ipv4Addr::new(x, y, z, 0)
    };
    match ip {
        IpAddr::V4(a) => IpAddr::V4(v4(a)),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(m) => IpAddr::V6(v4(m).to_ipv6_mapped()),
            None => {
                let s = a.segments();
                let third = if s[0] == 0x2002 { s[2] & 0xff00 } else { s[2] };
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], third, 0, 0, 0, 0, 0))
            }
        },
    }
}

/// The address truncated; the port is kept (it names no host).
fn truncate_socket(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(truncate_ip(a.ip()), a.port())
}

/// Whether an obfuscated name (RFC 7239 `_...`) could be an address
/// written another way: it holds four or more runs of digits (any
/// separators: `_198.51.100.7`, `_198_51_100_7`, `_198x51x100x7`), or what
/// follows the `_` parses as an IPv6 address once each `-`, `_` and `.` is
/// read as `:` (`_2001-db8--5`, `_2001_db8__5`, `_dead_beef__1`). Hex or
/// other encodings of an address (`_c6336407`) are not recognised.
fn address_like(name: &str) -> bool {
    let rest = &name[1..];
    let mut runs = 0;
    let mut in_run = false;
    for b in rest.bytes() {
        if b.is_ascii_digit() && !in_run {
            runs += 1;
        }
        in_run = b.is_ascii_digit();
    }
    runs >= 4
        || rest
            .replace(['-', '_', '.'], ":")
            .parse::<Ipv6Addr>()
            .is_ok()
}

/// One node of a forwarding header (`192.0.2.7`, `192.0.2.7:443`,
/// `2001:db8::1`, `[2001:db8::1]:443`), with its address truncated and the
/// rest as it was. `unknown` and RFC 7239 obfuscated names (`_hidden`) are
/// kept, unless the name could be an address written another way
/// ([`address_like`]); anything else that is not an address could still
/// hide one, so it is replaced by the placeholder.
fn truncate_node(node: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(node).unwrap_or("");
    let keep = text.eq_ignore_ascii_case("unknown")
        || (text.len() > 1
            && text.starts_with('_')
            && text[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !address_like(text));
    if keep {
        return node.to_vec();
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return truncate_ip(ip).to_string().into_bytes();
    }
    if let Ok(sa) = text.parse::<SocketAddr>() {
        return truncate_socket(sa).to_string().into_bytes();
    }
    if let Some(rest) = text.strip_prefix('[')
        && let Some(inner) = rest.strip_suffix(']')
        && let Ok(ip) = inner.parse::<Ipv6Addr>()
    {
        return format!("[{}]", truncate_ip(IpAddr::V6(ip))).into_bytes();
    }
    placeholder(node.len()).into_bytes()
}

/// Splits `value` at `sep`, applies `f` to each element without its
/// surrounding spaces and tabs, and joins it back as it was.
fn map_list(value: &[u8], sep: u8, mut f: impl FnMut(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for (i, part) in value.split(|&b| b == sep).enumerate() {
        if i > 0 {
            out.push(sep);
        }
        let (lead, inner, trail) = trim(part);
        out.extend_from_slice(lead);
        if !inner.is_empty() {
            out.extend(f(inner));
        }
        out.extend_from_slice(trail);
    }
    out
}

/// `part` as leading spaces and tabs, the rest, trailing spaces and tabs.
fn trim(part: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let ws = |b: &u8| b" \t".contains(b);
    let start = part.iter().position(|b| !ws(b)).unwrap_or(part.len());
    let end = part.len() - part.iter().rev().position(|b| !ws(b)).unwrap_or(0);
    let end = end.max(start);
    (&part[..start], &part[start..end], &part[end..])
}

/// A comma-separated list of nodes (`X-Forwarded-For` and the like).
fn truncate_list(value: &[u8]) -> Vec<u8> {
    map_list(value, b',', truncate_node)
}

/// `Forwarded` (RFC 7239): the `for` parameter of each element is truncated
/// like a node; everything else stays as sent. The value is parsed
/// strictly ([`forwarded`]); if it does not parse, the whole value is
/// replaced by the placeholder, as any node that is not an address is.
fn truncate_forwarded(value: &[u8]) -> Vec<u8> {
    forwarded(value).unwrap_or_else(|| placeholder(value.len()).into_bytes())
}

/// Parses `Forwarded` as `pair *( ("," / ";") pair )` with empty elements
/// allowed, `pair = token OWS "=" OWS ( quoted-string / value )`, and
/// returns it with each `for` value truncated. A quoted string (RFC 7230,
/// with `\` escapes) opens only as the first byte of a value; its content
/// is truncated with escapes resolved and quoted again. An unquoted value
/// is any run of visible bytes other than `"`, `,`, `;` and `=` (wider than
/// RFC 7239's token, so `for=192.0.2.7:80` and `for=[2001:db8::1]` parse).
/// Spaces around `=` are accepted (not RFC 7239, but sent). `None` if
/// anything else is found.
fn forwarded(v: &[u8]) -> Option<Vec<u8>> {
    let ws = |b: u8| b == b' ' || b == b'\t';
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let vchar = |b: u8| b > 0x20 && b != 0x7f && !b"\",;=".contains(&b);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    let skip_ws = |i: &mut usize, out: &mut Vec<u8>| {
        while *i < v.len() && ws(v[*i]) {
            out.push(v[*i]);
            *i += 1;
        }
    };
    loop {
        skip_ws(&mut i, &mut out);
        if i == v.len() {
            return Some(out);
        }
        if v[i] == b',' || v[i] == b';' {
            out.push(v[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < v.len() && tchar(v[i]) {
            i += 1;
        }
        if i == start {
            return None;
        }
        let is_for = v[start..i].eq_ignore_ascii_case(b"for");
        out.extend_from_slice(&v[start..i]);
        skip_ws(&mut i, &mut out);
        if v.get(i) != Some(&b'=') {
            return None;
        }
        out.push(b'=');
        i += 1;
        skip_ws(&mut i, &mut out);
        if v.get(i) == Some(&b'"') {
            let open = i;
            let mut inner = Vec::new();
            i += 1;
            loop {
                match *v.get(i)? {
                    b'"' => break,
                    b'\\' => {
                        inner.push(*v.get(i + 1)?);
                        i += 2;
                    }
                    b => {
                        inner.push(b);
                        i += 1;
                    }
                }
            }
            i += 1;
            if is_for {
                out.push(b'"');
                for b in truncate_node(&inner) {
                    if b == b'"' || b == b'\\' {
                        out.push(b'\\');
                    }
                    out.push(b);
                }
                out.push(b'"');
            } else {
                out.extend_from_slice(&v[open..i]);
            }
        } else {
            let start = i;
            while i < v.len() && vchar(v[i]) {
                i += 1;
            }
            if i == start {
                return None;
            }
            if is_for {
                out.extend(truncate_node(&v[start..i]));
            } else {
                out.extend_from_slice(&v[start..i]);
            }
        }
        skip_ws(&mut i, &mut out);
        match v.get(i) {
            None => return Some(out),
            Some(&b) if b == b',' || b == b';' => {
                out.push(b);
                i += 1;
            }
            Some(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(v: &str) -> String {
        String::from_utf8(truncate_list(v.as_bytes())).unwrap()
    }

    fn fwd(v: &str) -> String {
        String::from_utf8(truncate_forwarded(v.as_bytes())).unwrap()
    }

    #[test]
    fn addresses_are_truncated_to_their_network() {
        let t = |s: &str| truncate_ip(s.parse().unwrap()).to_string();
        assert_eq!(t("203.0.113.77"), "203.0.113.0");
        assert_eq!(t("2001:db8:85a3:8d3:1319:8a2e:370:7348"), "2001:db8:85a3::");
        assert_eq!(t("::ffff:198.51.100.9"), "::ffff:198.51.100.0");
        // 6to4: the embedded IPv4 address (192.0.2.7) is cut to its /24.
        assert_eq!(t("2002:c000:0207::1"), "2002:c000:200::");
        assert_eq!(t("2002:cb00:7107:5:6::9"), "2002:cb00:7100::");
        // Embedded in the low 32 bits: the /48 cut already zeroes it.
        assert_eq!(t("64:ff9b::c000:207"), "64:ff9b::");
        assert_eq!(t("2001:0:4136:e378:8000:63bf:3fff:fdd2"), "2001:0:4136::");
        assert_eq!(
            truncate_socket("[2001:db8:1:2::5]:443".parse().unwrap()).to_string(),
            "[2001:db8:1::]:443"
        );
    }

    #[test]
    fn forwarding_lists_keep_their_shape() {
        assert_eq!(
            list("203.0.113.7, 198.51.100.200:8080,\t2001:db8:a:b::1"),
            "203.0.113.0, 198.51.100.0:8080,\t2001:db8:a::"
        );
        assert_eq!(list("[2001:db8:a:b::1]:80"), "[2001:db8:a::]:80");
        assert_eq!(list("[2001:db8:a:b::1]"), "[2001:db8:a::]");
        assert_eq!(list("unknown, _gateway-1"), "unknown, _gateway-1");
        // Not an address, and could hide one: replaced.
        assert_eq!(list("203.0.113.7x, "), "__redacted_12__, ");
        assert_eq!(list("host-203-0-113-7"), "__redacted_16__");
        assert_eq!(list(""), "");
        // Obfuscated names that are addresses written another way.
        assert_eq!(list("_198.51.100.7"), "__redacted_13__");
        assert_eq!(list("_198-51-100-7"), "__redacted_13__");
        assert_eq!(list("_gw.10.1.2.3"), "__redacted_12__");
        assert_eq!(list("_2001-db8-1-2--5"), "__redacted_16__");
        assert_eq!(list("_2001-db8--5"), "__redacted_12__");
        // Any separators between the digit runs, and IPv6 with `_` or `.`
        // (second review of #81).
        assert_eq!(
            list("_198_51_100_7, _198x51x100x7, _2001_db8__5, _dead_beef__1"),
            "__redacted_13__, __redacted_13__, __redacted_12__, __redacted_13__"
        );
        // Real obfuscated names stay, numbers in them included.
        assert_eq!(
            list("_hidden, _gw-1, _a1.b2, _10.1.2"),
            "_hidden, _gw-1, _a1.b2, _10.1.2"
        );
        // Four digit runs are replaced, whatever their values.
        assert_eq!(list("_1.2.3.256"), "__redacted_10__");
    }

    #[test]
    fn forwarded_for_parameters_are_truncated() {
        assert_eq!(
            fwd("for=192.0.2.60;proto=http;by=203.0.113.43"),
            "for=192.0.2.0;proto=http;by=203.0.113.43"
        );
        assert_eq!(
            fwd(r#"For="[2001:db8:cafe::17]:4711", for=198.51.100.17"#),
            r#"For="[2001:db8:cafe::]:4711", for=198.51.100.0"#
        );
        assert_eq!(
            fwd("for=unknown;host=example.com"),
            "for=unknown;host=example.com"
        );
    }

    #[test]
    fn every_address_header_is_truncated() {
        // Decision 1 and its extension of 2026-12-09 (issue #79 item 4).
        let names = [
            "X-Forwarded-For",
            "X-Real-IP",
            "True-Client-IP",
            "CF-Connecting-IP",
            "X-Client-IP",
            "X-Cluster-Client-IP",
            "Fastly-Client-IP",
            "X-Envoy-External-Address",
            "X-Original-Forwarded-For",
            "Client-IP",
            "client-ip",
        ];
        let mut e = Event::from_json(
            br#"{"id":"01JDZ3K7Q4R8S6T2V9W5X1Y0AB","time":"2026-12-03T09:15:30.123Z",
                 "site":"default","client":null,"peer":null,"method":"GET","target":"/",
                 "headers":[],"body":{"state":"none","size_bytes":0,"prefix_base64":""},
                 "decisions":[],"action":"allow","status":null,"enforced_by":null,
                 "failure_reason":null,"duration_ms":1.0,"revision":1,"flags":[],
                 "label":"none"}"#,
        )
        .unwrap();
        for n in names.iter().chain(&["X-Other", "Client-IP-Note"]) {
            e.headers.push(crate::record::EventHeader {
                name: n.as_bytes().to_vec(),
                value: Some(b"198.51.100.23, 2001:db8:aa:bb::7".to_vec()),
                redacted_bytes: None,
            });
        }
        for_export(&mut e);
        for h in &e.headers {
            let v = String::from_utf8(h.value.clone().unwrap()).unwrap();
            let name = String::from_utf8(h.name.clone()).unwrap();
            if names.contains(&name.as_str()) {
                assert_eq!(v, "198.51.100.0, 2001:db8:aa::", "{name}");
            } else {
                assert_eq!(
                    v, "198.51.100.23, 2001:db8:aa:bb::7",
                    "{name} is not touched"
                );
            }
        }
    }

    #[test]
    fn forwarded_is_parsed_strictly() {
        // A quote opens only at the start of a value; a stray one makes the
        // value unparsable, and it is replaced whole (second review of
        // #81: the proxy-appended address must not slip through).
        assert_eq!(fwd(r#"host=a"b, for=198.51.100.7"#), "__redacted_26__");
        assert_eq!(fwd(r#"proto=h"ttp;for=198.51.100.7"#), "__redacted_28__");
        assert_eq!(fwd(r#"for=198.51.100.7, host="a"b""#), "__redacted_28__");
        for bad in [
            "for",
            "=1.2.3.4",
            "for=",
            "for=1.2.3.4 x",
            "f(r=1",
            "for=a=b",
        ] {
            assert_eq!(fwd(bad), placeholder(bad.len()), "{bad}");
        }
        // Empty elements and pairs are allowed.
        assert_eq!(fwd(" , for=198.51.100.7;; ,"), " , for=198.51.100.0;; ,");
        assert_eq!(fwd(""), "");
        // Other parameters stay byte for byte, quoted ones included.
        assert_eq!(
            fwd(r#"by="_p\"x";for=198.51.100.7;host=a.example"#),
            r#"by="_p\"x";for=198.51.100.0;host=a.example"#
        );
    }

    #[test]
    fn forwarded_splits_outside_quoted_strings() {
        // A comma or semicolon inside quotes is not a separator.
        assert_eq!(fwd(r#"for="_a,198.51.100.7""#), r#"for="__redacted_15__""#);
        assert_eq!(fwd(r#"for="_a;198.51.100.7""#), r#"for="__redacted_15__""#);
        assert_eq!(
            fwd(r#"for="198.51.100.7";host="a,b", for=203.0.113.9"#),
            r#"for="198.51.100.0";host="a,b", for=203.0.113.0"#
        );
        // Escapes inside quotes.
        assert_eq!(fwd(r#"for="198.51.100.\7""#), r#"for="198.51.100.0""#);
        assert_eq!(fwd(r#"for="\",198.51.100.7""#), r#"for="__redacted_14__""#);
        // A quote is not part of an obfuscated name: replaced, and the result quoted.
        assert_eq!(fwd(r#"for="_a\"b""#), r#"for="__redacted_4__""#);
        // Spaces around `=` (not RFC 7239, but sent).
        assert_eq!(
            fwd("for = 198.51.100.7 ;proto=http"),
            "for = 198.51.100.0 ;proto=http"
        );
        assert_eq!(
            fwd(r#"For= "[2001:db8:cafe::17]:4711""#),
            r#"For= "[2001:db8:cafe::]:4711""#
        );
        // A value that does not parse is replaced whole.
        assert_eq!(fwd(r#"for="198.51.100.7"#), "__redacted_17__");
        // An obfuscated name with an address in it.
        assert_eq!(fwd("for=_198.51.100.7"), "for=__redacted_13__");
    }
}
