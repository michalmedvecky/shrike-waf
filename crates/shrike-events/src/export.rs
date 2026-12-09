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
use crate::redact::placeholder;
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
/// (C7 product owner decision 1). `Forwarded` is handled apart: only its
/// `for=` parameters are client addresses.
const ADDRESS_HEADERS: [&str; 4] = [
    "x-forwarded-for",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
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
/// address is truncated as IPv4.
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
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
        },
    }
}

/// The address truncated; the port is kept (it names no host).
fn truncate_socket(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(truncate_ip(a.ip()), a.port())
}

/// One node of a forwarding header (`192.0.2.7`, `192.0.2.7:443`,
/// `2001:db8::1`, `[2001:db8::1]:443`), with its address truncated and the
/// rest as it was. `unknown` and RFC 7239 obfuscated names (`_hidden`) are
/// kept; anything else that is not an address could still hide one, so it
/// is replaced by the placeholder.
fn truncate_node(node: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(node).unwrap_or("");
    let keep = text.eq_ignore_ascii_case("unknown")
        || (text.len() > 1
            && text.starts_with('_')
            && text[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)));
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
        let start = part.iter().position(|b| !b" \t".contains(b));
        let Some(start) = start else {
            out.extend_from_slice(part);
            continue;
        };
        let end = part.len()
            - part
                .iter()
                .rev()
                .position(|b| !b" \t".contains(b))
                .unwrap_or(0);
        out.extend_from_slice(&part[..start]);
        out.extend(f(&part[start..end]));
        out.extend_from_slice(&part[end..]);
    }
    out
}

/// A comma-separated list of nodes (`X-Forwarded-For` and the like).
fn truncate_list(value: &[u8]) -> Vec<u8> {
    map_list(value, b',', truncate_node)
}

/// `Forwarded` (RFC 7239): the `for=` parameter of each element, quoted or
/// not, is truncated like a node; other parameters stay.
fn truncate_forwarded(value: &[u8]) -> Vec<u8> {
    map_list(value, b',', |element| {
        map_list(element, b';', |pair| {
            if pair.len() < 4 || !pair[..4].eq_ignore_ascii_case(b"for=") {
                return pair.to_vec();
            }
            let v = &pair[4..];
            let mut out = pair[..4].to_vec();
            if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
                out.push(b'"');
                out.extend(truncate_node(&v[1..v.len() - 1]));
                out.push(b'"');
            } else {
                out.extend(truncate_node(v));
            }
            out
        })
    })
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
}
