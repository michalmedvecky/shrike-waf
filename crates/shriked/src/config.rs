//! The daemon configuration, `shriked.yaml` (spec 6.2, contract C4).
//!
//! It configures the process, not security behaviour. Every key has a safe
//! default, so the daemon runs with no file at all; unknown keys are an
//! error that names the file and line. The `api` and `events` sections are
//! read and validated here and used by the local API (W6) and the event
//! store (W7).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer};

use crate::resource::is_label;
use crate::yaml;

/// Where the daemon looks for its configuration when `--config` is not
/// given. A missing file there means "all defaults".
pub const DEFAULT_PATH: &str = "/etc/shrike/shriked.yaml";

/// The whole daemon configuration.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// This instance's identity.
    pub instance: Instance,
    /// The connector protocol listeners.
    pub connector: Connector,
    /// The local API (W6).
    pub api: Api,
    /// The async runtime.
    pub runtime: Runtime,
    /// File-origin resources.
    pub resources_dir: PathBuf,
    /// Revisions, api-origin resources and engine state.
    pub state_dir: PathBuf,
    /// The event store (W7).
    pub events: Events,
    /// The link to a control plane (C10); `None` (the default) means no
    /// link and nothing outbound.
    pub control_plane: Option<ControlPlane>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        DaemonConfig {
            instance: Instance::default(),
            connector: Connector::default(),
            api: Api::default(),
            runtime: Runtime::default(),
            resources_dir: PathBuf::from("/etc/shrike/resources"),
            state_dir: PathBuf::from("/var/lib/shrike"),
            events: Events::default(),
            control_plane: None,
        }
    }
}

/// `control_plane` (contract C10, "`shriked.yaml`: the control_plane
/// block"). Read at start only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlane {
    /// The control plane's origin: `https://host` or `https://host:port`.
    #[serde(deserialize_with = "from_url")]
    pub url: CpUrl,
    /// The enrolment token, first line.
    #[serde(default = "default_token_file")]
    pub enrolment_token_file: PathBuf,
    /// PEM CA certificates; when set, the only ones trusted.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// An HTTP proxy reached with `CONNECT`.
    #[serde(default, deserialize_with = "opt_from_proxy")]
    pub proxy: Option<ProxyUrl>,
}

fn default_token_file() -> PathBuf {
    PathBuf::from("/etc/shrike/enrolment-token")
}

/// `control_plane.url`, parsed: the origin the credential is bound to
/// (scheme `https`, lowercased host, port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpUrl {
    /// The host, lowercased; an IPv6 literal without its brackets.
    pub host: String,
    /// The port, 443 unless given.
    pub port: u16,
    /// Whether the port was written in the url.
    pub explicit_port: bool,
}

impl CpUrl {
    /// Parses `https://host` or `https://host:port`; no path, query,
    /// fragment or userinfo.
    pub fn parse(s: &str) -> Result<CpUrl, String> {
        let (host, port) =
            parse_origin(s, "https", "https://cp.example or https://cp.example:8443")?;
        Ok(CpUrl {
            host,
            port: port.unwrap_or(443),
            explicit_port: port.is_some(),
        })
    }

    /// Whether the host is an IPv6 literal.
    pub fn is_ipv6(&self) -> bool {
        self.host.contains(':')
    }

    /// `host:port` with IPv6 literals in brackets, as `CONNECT` and `Host`
    /// take it (`Host` without the port when it is implicit).
    pub fn authority(&self, with_port: bool) -> String {
        let host = if self.is_ipv6() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if with_port {
            format!("{host}:{}", self.port)
        } else {
            host
        }
    }

    /// Two urls name the same origin (C10 enrolment rule 11).
    pub fn same_origin(&self, other: &CpUrl) -> bool {
        self.host == other.host && self.port == other.port
    }
}

impl fmt::Display for CpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}", self.authority(self.explicit_port))
    }
}

/// `control_plane.proxy`, parsed: `http://host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    /// The host, lowercased; an IPv6 literal without its brackets.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl ProxyUrl {
    /// Parses `http://host:port`; no userinfo, path or query.
    pub fn parse(s: &str) -> Result<ProxyUrl, String> {
        let example = "http://proxy.example:3128";
        match parse_origin(s, "http", example)? {
            (host, Some(port)) => Ok(ProxyUrl { host, port }),
            (_, None) => Err(format!(
                "{} must give a port, such as {example}",
                crate::parse_error::show_value(s, true)
            )),
        }
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "http://[{}]:{}", self.host, self.port)
        } else {
            write!(f, "http://{}:{}", self.host, self.port)
        }
    }
}

/// `s` with any user name and password before the host replaced by `***`,
/// so that an error never echoes a password.
fn mask_userinfo(s: &str) -> String {
    let start = s.find("://").map_or(0, |i| i + 3);
    let end = s[start..]
        .find(['/', '?', '#'])
        .map_or(s.len(), |i| start + i);
    match s[start..end].rfind('@') {
        Some(at) => format!("{}***{}", &s[..start], &s[start + at..]),
        None => s.to_owned(),
    }
}

/// Splits `<scheme>://host[:port]` into the lowercased host and the port.
/// The host is a DNS name (letters, digits, `.` and `-`), an IPv4 literal
/// or a bracketed IPv6 literal.
fn parse_origin(s: &str, scheme: &str, example: &str) -> Result<(String, Option<u16>), String> {
    let shown = crate::parse_error::show_value(&mask_userinfo(s), true);
    let bad = |why: &str| format!("{shown} {why}; write it as {example}");
    let prefix = format!("{scheme}://");
    let rest = match s.get(..prefix.len()) {
        Some(p) if p.eq_ignore_ascii_case(&prefix) => &s[prefix.len()..],
        _ => return Err(bad(&format!("must start with {prefix}"))),
    };
    if rest.contains('@') {
        return Err(bad("must not hold a user name or password"));
    }
    if rest.contains(['/', '?', '#']) {
        return Err(bad("must not have a path, query or fragment"));
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let Some((addr, after)) = v6.split_once(']') else {
            return Err(bad("has an unclosed ["));
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad("has an invalid IPv6 address"));
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| bad("has text after ]"))?),
        };
        (addr.to_ascii_lowercase(), port)
    } else {
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        let dns_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
            })
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !dns_ok {
            return Err(bad("has no valid host name"));
        }
        (host.to_ascii_lowercase(), port)
    };
    let port = match port {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => Some(n),
            _ => return Err(bad("has a port that is not from 1 to 65535")),
        },
    };
    Ok((host, port))
}

fn from_url<'de, D: Deserializer<'de>>(d: D) -> Result<CpUrl, D::Error> {
    let s = String::deserialize(d)?;
    CpUrl::parse(&s).map_err(serde::de::Error::custom)
}

fn opt_from_proxy<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ProxyUrl>, D::Error> {
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) => ProxyUrl::parse(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// `instance`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Instance {
    /// The instance name, an RFC 1123 label. Default: the short hostname,
    /// lowercased, or `shriked` if that is not a valid label.
    pub name: String,
    /// Free labels, reported by the API.
    pub labels: BTreeMap<String, String>,
}

impl Default for Instance {
    fn default() -> Self {
        Instance {
            name: default_instance_name(),
            labels: BTreeMap::new(),
        }
    }
}

/// `connector`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Connector {
    /// The Unix socket path (spec 5.1).
    pub socket: PathBuf,
    /// A loopback TCP listener; off by default.
    #[serde(deserialize_with = "opt_from_str")]
    pub tcp_listen: Option<SocketAddr>,
    /// Streams one connection may have in flight; more are answered with
    /// `OVERLOADED`. Sent in HELLO_ACK.
    pub max_streams_per_connection: u32,
}

impl Default for Connector {
    fn default() -> Self {
        Connector {
            socket: PathBuf::from("/run/shrike/shriked.sock"),
            tcp_listen: None,
            max_streams_per_connection: 4096,
        }
    }
}

/// `api.auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiAuth {
    /// A bearer token from `token_file`.
    Token,
    /// No authentication; only allowed on a loopback address.
    None,
}

/// `api.tls`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// PEM certificate chain.
    pub cert_file: PathBuf,
    /// PEM private key.
    pub key_file: PathBuf,
}

/// `api`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    /// The listen address.
    #[serde(deserialize_with = "from_str")]
    pub listen: SocketAddr,
    /// Authentication.
    pub auth: ApiAuth,
    /// The token file; generated on first start (W6).
    pub token_file: PathBuf,
    /// TLS; off by default.
    pub tls: Option<Tls>,
    /// Serve `/metrics` and `/healthz` without a token.
    pub metrics_public: bool,
}

impl Default for Api {
    fn default() -> Self {
        Api {
            listen: SocketAddr::from(([127, 0, 0, 1], 7480)),
            auth: ApiAuth::Token,
            token_file: PathBuf::from("/etc/shrike/api-token"),
            tls: None,
            metrics_public: true,
        }
    }
}

/// `runtime.worker_threads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerThreads {
    /// One per CPU core.
    Auto,
    /// A fixed number.
    Fixed(usize),
}

impl<'de> Deserialize<'de> for WorkerThreads {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            N(u64),
            S(String),
            // Anything else (-1, 1.5, a list) gets the message below, not
            // serde's "did not match any variant".
            #[allow(dead_code)]
            Other(serde::de::IgnoredAny),
        }
        match Raw::deserialize(d)? {
            Raw::S(s) if s == "auto" => Ok(WorkerThreads::Auto),
            Raw::N(n) if (1..=1024).contains(&n) => Ok(WorkerThreads::Fixed(n as usize)),
            _ => Err(serde::de::Error::custom("must be auto or from 1 to 1024")),
        }
    }
}

/// `runtime`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runtime {
    /// Worker threads of the request runtime.
    pub worker_threads: WorkerThreads,
}

impl Default for Runtime {
    fn default() -> Self {
        Runtime {
            worker_threads: WorkerThreads::Auto,
        }
    }
}

/// `events` (W7).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Events {
    /// Largest store size.
    pub max_bytes: u64,
    /// Oldest event kept.
    pub max_age_days: u32,
    /// Body prefix stored per event.
    pub capture_body_bytes: u32,
    /// Fraction of clean requests stored.
    pub clean_sample_ratio: f64,
    /// The redaction rule set: `default`, or `none` for lab and honeypot
    /// instances only (C7 product owner decision 5).
    pub redaction: String,
    /// Extra sensitive-name strings, added to the default list of contract
    /// C7.
    pub redact_names: Vec<String>,
}

impl Events {
    /// `events.redaction: none`: nothing is redacted or withheld.
    pub fn redaction_off(&self) -> bool {
        self.redaction == "none"
    }
}

impl Default for Events {
    fn default() -> Self {
        Events {
            max_bytes: 1 << 30,
            max_age_days: 7,
            capture_body_bytes: 8192,
            clean_sample_ratio: 0.0,
            redaction: "default".into(),
            redact_names: Vec::new(),
        }
    }
}

fn from_str<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let s = String::deserialize(d)?;
    s.parse().map_err(|_| addr_error(&s))
}

/// The error for an address that does not parse, with the value.
fn addr_error<E: serde::de::Error>(s: &str) -> E {
    E::custom(format!(
        "{} must be an address and port, such as 127.0.0.1:7480",
        crate::parse_error::show_value(s, true)
    ))
}

fn opt_from_str<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) => s.parse().map(Some).map_err(|_| addr_error(&s)),
    }
}

/// The short hostname, lowercased, if it is an RFC 1123 label.
fn default_instance_name() -> String {
    let raw = ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let short = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if is_label(&short) {
        short
    } else {
        "shriked".into()
    }
}

/// Why the configuration cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl DaemonConfig {
    /// Reads and validates the file at `path`. When `required` is false and
    /// the file does not exist, every default applies.
    pub fn load(path: &Path, required: bool) -> Result<Self, ConfigError> {
        let text = match read_limited(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {
                return Ok(DaemonConfig::default());
            }
            Err(e) => {
                return Err(ConfigError(format!(
                    "cannot read config {}: {e}",
                    path.display()
                )));
            }
        };
        Self::parse(&text, path)
    }

    /// Parses and validates configuration text read from `path`.
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let cfg: DaemonConfig = if text.lines().all(|l| {
            let t = l.trim();
            t.is_empty() || t.starts_with('#') || t == "---"
        }) {
            DaemonConfig::default()
        } else {
            yaml::from_str(text, 1).map_err(|e| match e.line {
                Some(line) => ConfigError(format!(
                    "invalid config {} line {line}: {}",
                    path.display(),
                    e.config_message()
                )),
                None => ConfigError(format!(
                    "invalid config {}: {}",
                    path.display(),
                    e.config_message()
                )),
            })?
        };
        cfg.validate()
            .map_err(|m| ConfigError(format!("invalid config {}: {m}", path.display())))?;
        Ok(cfg)
    }

    /// Checks the rules a value-by-value parse cannot.
    pub fn validate(&self) -> Result<(), String> {
        if !is_label(&self.instance.name) {
            return Err(format!(
                "instance.name: {:?} must be an RFC 1123 label (lowercase letters, digits and -, at most 63)",
                self.instance.name
            ));
        }
        for (k, v) in &self.instance.labels {
            let key_ok = k.len() <= 63
                && k.starts_with(|c: char| c.is_ascii_lowercase())
                && k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !key_ok {
                return Err(format!(
                    "instance.labels: key {k:?} must be snake_case, at most 63 characters"
                ));
            }
            if v.len() > 256 {
                return Err(format!("instance.labels.{k}: must be at most 256 bytes"));
            }
        }
        for (key, p) in [
            ("connector.socket", &self.connector.socket),
            ("api.token_file", &self.api.token_file),
            ("resources_dir", &self.resources_dir),
            ("state_dir", &self.state_dir),
        ] {
            if !p.is_absolute() {
                return Err(format!(
                    "{key}: {:?} must be an absolute path",
                    p.display().to_string()
                ));
            }
        }
        // sockaddr_un holds at most 108 bytes (104 on macOS), with the NUL.
        if self.connector.socket.as_os_str().len() > 100 {
            return Err("connector.socket: must be at most 100 bytes".into());
        }
        if let Some(addr) = self.connector.tcp_listen
            && !addr.ip().is_loopback()
        {
            return Err(format!(
                "connector.tcp_listen: {addr} must be a loopback address (127.0.0.1 or [::1])"
            ));
        }
        let streams = self.connector.max_streams_per_connection;
        if !(1..=65_536).contains(&streams) {
            return Err(format!(
                "connector.max_streams_per_connection: {streams} must be from 1 to 65536"
            ));
        }
        // The admin API has no TLS in this build, and spec 6.2 refuses a
        // non-loopback listen without it, so both are refused here, where
        // `shriked --check` sees them, not only when the API starts.
        if self.api.tls.is_some() {
            return Err(
                "api.tls: is not supported in this build; remove it and keep api.listen on a loopback address"
                    .into(),
            );
        }
        if !self.api.listen.ip().is_loopback() {
            return Err(format!(
                "api.listen: {} must be a loopback address (127.0.0.1 or [::1]); this build does not serve the admin API over TLS",
                self.api.listen
            ));
        }
        if !(1..=3650).contains(&self.events.max_age_days) {
            return Err(format!(
                "events.max_age_days: {} must be from 1 to 3650",
                self.events.max_age_days
            ));
        }
        if self.events.max_bytes < 1 << 20 {
            return Err(format!(
                "events.max_bytes: {} must be at least 1048576 (1 MiB)",
                self.events.max_bytes
            ));
        }
        if self.events.capture_body_bytes > 1 << 20 {
            return Err(format!(
                "events.capture_body_bytes: {} must be at most 1048576 (1 MiB)",
                self.events.capture_body_bytes
            ));
        }
        let r = self.events.clean_sample_ratio;
        if !(0.0..=1.0).contains(&r) {
            return Err(format!(
                "events.clean_sample_ratio: {r} must be from 0 to 1"
            ));
        }
        if self.events.max_bytes < 64 * u64::from(self.events.capture_body_bytes) {
            return Err(format!(
                "events.max_bytes: {} must be at least 64 times events.capture_body_bytes ({}), so that one event always fits",
                self.events.max_bytes,
                64 * u64::from(self.events.capture_body_bytes)
            ));
        }
        if self.events.redact_names.len() > 64 {
            return Err(format!(
                "events.redact_names: {} entries, at most 64 are allowed",
                self.events.redact_names.len()
            ));
        }
        for n in &self.events.redact_names {
            if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            {
                return Err(format!(
                    "events.redact_names: {n:?} must be 1 to 64 printable ASCII characters"
                ));
            }
            if n.bytes().all(|b| b == b'-' || b == b'_') {
                return Err(format!(
                    "events.redact_names: {n:?} must hold a character other than - and _"
                ));
            }
        }
        if !matches!(self.events.redaction.as_str(), "default" | "none") {
            return Err(format!(
                "events.redaction: {:?} is not one of: default, none",
                self.events.redaction
            ));
        }
        if let Some(cp) = &self.control_plane {
            let mut paths = vec![(
                "control_plane.enrolment_token_file",
                &cp.enrolment_token_file,
            )];
            if let Some(ca) = &cp.ca_file {
                paths.push(("control_plane.ca_file", ca));
            }
            for (key, p) in paths {
                if !p.is_absolute() {
                    return Err(format!(
                        "{key}: {:?} must be an absolute path",
                        p.display().to_string()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Reads a file of at most [`yaml::MAX_FILE_BYTES`].
pub(crate) fn read_limited(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut text = String::new();
    f.take(yaml::MAX_FILE_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > yaml::MAX_FILE_BYTES {
        return Err(std::io::Error::other(format!(
            "file is larger than {} bytes",
            yaml::MAX_FILE_BYTES
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<DaemonConfig, ConfigError> {
        DaemonConfig::parse(text, Path::new("/etc/shrike/shriked.yaml"))
    }

    #[test]
    fn empty_and_missing_mean_defaults() {
        let d = DaemonConfig::default();
        assert_eq!(parse("").unwrap(), d);
        assert_eq!(parse("# nothing\n").unwrap(), d);
        let missing = Path::new("/nonexistent/shriked.yaml");
        assert_eq!(DaemonConfig::load(missing, false).unwrap(), d);
        assert!(DaemonConfig::load(missing, true).is_err());
        assert_eq!(d.connector.socket, Path::new("/run/shrike/shriked.sock"));
        assert_eq!(d.connector.max_streams_per_connection, 4096);
        assert_eq!(d.api.listen.to_string(), "127.0.0.1:7480");
        d.validate().unwrap();
    }

    #[test]
    fn spec_example_parses() {
        let text = "\
instance:
  name: web-01
  labels: {env: prod}
connector:
  socket: /run/shrike/shriked.sock
  tcp_listen: null
  max_streams_per_connection: 4096
api:
  listen: 127.0.0.1:7480
  auth: token
  token_file: /etc/shrike/api-token
  tls: null
  metrics_public: true
runtime:
  worker_threads: auto
resources_dir: /etc/shrike/resources
state_dir: /var/lib/shrike
events:
  max_bytes: 1073741824
  max_age_days: 7
  capture_body_bytes: 8192
  clean_sample_ratio: 0.0
  redaction: default
";
        let c = parse(text).unwrap();
        assert_eq!(c.instance.name, "web-01");
        assert_eq!(c.instance.labels["env"], "prod");
        assert_eq!(c.runtime.worker_threads, WorkerThreads::Auto);
        let c = parse("runtime: {worker_threads: 3}\nconnector: {tcp_listen: '127.0.0.1:7481'}\n")
            .unwrap();
        assert_eq!(c.runtime.worker_threads, WorkerThreads::Fixed(3));
        assert_eq!(c.connector.tcp_listen.unwrap().port(), 7481);
    }

    #[test]
    fn unknown_key_names_file_and_line() {
        let e = parse("api:\n  listen: 127.0.0.1:7480\n  listn: x\n").unwrap_err();
        assert!(
            e.0.starts_with(
                "invalid config /etc/shrike/shriked.yaml line 3: api.listn: unknown key (did you mean api.listen?)"
            ),
            "{e}"
        );
    }

    /// One message per error class, pinned (X7 M5, #60 T4-3): the full key
    /// path, the value and what is allowed, without parser terms. The same
    /// wording reaches API clients for resources.
    #[test]
    fn messages_name_path_value_and_rule() {
        let cases = [
            (
                "api:\n  listn: x\n",
                "line 2: api.listn: unknown key (did you mean api.listen?)",
            ),
            (
                "api: {listn: x}\n",
                "line 1: api.listn: unknown key (did you mean api.listen?)",
            ),
            (
                "events:\n  redaction: detct\n",
                "events.redaction: \"detct\" is not one of: default, none",
            ),
            (
                "api:\n  auth: tokn\n",
                "line 2: api.auth: \"tokn\" is not one of: token, none (did you mean token?)",
            ),
            (
                "connector:\n  max_streams_per_connection: \"lots\"\n",
                "line 2: connector.max_streams_per_connection: \"lots\" must be a whole number",
            ),
            (
                "connector:\n  max_streams_per_connection: 0\n",
                "connector.max_streams_per_connection: 0 must be from 1 to 65536",
            ),
            (
                "api:\n  metrics_public: yes\n",
                "line 2: api.metrics_public: \"yes\" must be true or false",
            ),
            (
                "runtime:\n  worker_threads: 0\n",
                "line 2: runtime.worker_threads: 0 must be auto or from 1 to 1024",
            ),
            (
                "runtime:\n  worker_threads: -1\n",
                "line 2: runtime.worker_threads: -1 must be auto or from 1 to 1024",
            ),
            (
                "runtime:\n  worker_threads: 1.5\n",
                "line 2: runtime.worker_threads: 1.5 must be auto or from 1 to 1024",
            ),
            (
                "runtime:\n  worker_threads: many\n",
                "line 2: runtime.worker_threads: \"many\" must be auto or from 1 to 1024",
            ),
            (
                "api:\n  listen: nope\n",
                "line 2: api.listen: \"nope\" must be an address and port, such as 127.0.0.1:7480",
            ),
            (
                "api:\n  tls: {cert_file: /c}\n",
                "line 2: api.tls.key_file: missing key",
            ),
            (
                "events:\n  clean_sample_ratio: half\n",
                "line 2: events.clean_sample_ratio: \"half\" must be a number",
            ),
            (
                "events:\n  clean_sample_ratio: 2\n",
                "events.clean_sample_ratio: 2 must be from 0 to 1",
            ),
            (
                "api: [\n",
                "line 1: api: must be a mapping of keys to values",
            ),
            ("foo: 1\n", "line 1: foo: unknown key (known keys: "),
        ];
        for (text, want) in cases {
            let e = parse(text).unwrap_err();
            let prefix = "invalid config /etc/shrike/shriked.yaml";
            let rest = e.0.strip_prefix(prefix).unwrap_or(&e.0);
            let rest = rest
                .strip_prefix(' ')
                .or(rest.strip_prefix(": "))
                .unwrap_or(rest);
            assert!(rest.starts_with(want), "{text:?}: {e}");
            for jargon in [
                "`",
                "variant",
                "strict mode",
                "mapping start",
                "u32",
                "field",
            ] {
                assert!(!e.0.contains(jargon), "{text:?}: {e}");
            }
        }
    }

    #[test]
    fn start_up_rules() {
        for text in [
            "api: {listen: '0.0.0.0:7480', auth: none}\n",
            "api: {listen: '0.0.0.0:7480'}\n",
            "api: {listen: '[2001:db8::1]:7480', auth: token}\n",
        ] {
            let e = parse(text).unwrap_err();
            assert!(
                e.0.contains("api.listen: ") && e.0.contains("must be a loopback address"),
                "{text:?}: {e}"
            );
        }
        parse("api: {listen: '[::1]:7480', auth: none}\n").unwrap();
        // TLS is not in this build: refused by validate, so that
        // `shriked --check` says so, not only the start.
        for text in [
            "api: {tls: {cert_file: /c, key_file: /k}}\n",
            "api: {listen: '0.0.0.0:7480', tls: {cert_file: /c, key_file: /k}}\n",
        ] {
            let e = parse(text).unwrap_err();
            assert!(
                e.0.contains("api.tls: is not supported in this build"),
                "{text:?}: {e}"
            );
        }
        let e = parse("connector: {tcp_listen: '0.0.0.0:7481'}\n").unwrap_err();
        assert!(e.0.contains("must be a loopback address"), "{e}");
        let e = parse("state_dir: relative\n").unwrap_err();
        assert!(
            e.0.contains("state_dir: \"relative\" must be an absolute path"),
            "{e}"
        );
        let e = parse("instance: {name: Web_01}\n").unwrap_err();
        assert!(e.0.contains("instance.name"), "{e}");
        let e = parse("runtime: {worker_threads: 0}\n").unwrap_err();
        assert!(e.0.contains("line 1"), "{e}");
        let e = parse("events: {redaction: off}\n").unwrap_err();
        assert!(e.0.contains("events.redaction"), "{e}");
        assert!(
            !parse("events: {redaction: default}\n")
                .unwrap()
                .events
                .redaction_off()
        );
        assert!(
            parse("events: {redaction: none}\n")
                .unwrap()
                .events
                .redaction_off()
        );
        assert!(!DaemonConfig::default().events.redaction_off());
        let c = parse("events: {redact_names: [pin, iban]}\n").unwrap();
        assert_eq!(c.events.redact_names, ["pin", "iban"]);
        for bad in ["[\"\"]", "[\"_-\"]", "[\"caf\u{e9}\"]"] {
            let e = parse(&format!("events: {{redact_names: {bad}}}\n")).unwrap_err();
            assert!(e.0.contains("events.redact_names"), "{bad}: {e}");
        }
        let many = (0..65)
            .map(|i| format!("n{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let e = parse(&format!("events: {{redact_names: [{many}]}}\n")).unwrap_err();
        assert!(e.0.contains("at most 64"), "{e}");
        let e = parse("events: {max_bytes: 1048576, capture_body_bytes: 32768}\n").unwrap_err();
        assert!(e.0.contains("64 times"), "{e}");
    }

    #[test]
    fn control_plane_block() {
        assert_eq!(parse("").unwrap().control_plane, None);
        assert_eq!(parse("control_plane: null\n").unwrap().control_plane, None);
        let c = parse("control_plane:\n  url: https://CP.Example\n")
            .unwrap()
            .control_plane
            .unwrap();
        assert_eq!(c.url.host, "cp.example");
        assert_eq!(c.url.port, 443);
        assert_eq!(c.url.to_string(), "https://cp.example");
        assert_eq!(
            c.enrolment_token_file,
            Path::new("/etc/shrike/enrolment-token")
        );
        assert_eq!(c.ca_file, None);
        assert_eq!(c.proxy, None);
        let c = parse(
            "control_plane:\n  url: 'https://[2001:DB8::1]:8443'\n  enrolment_token_file: /run/t\n  ca_file: /etc/shrike/cp-ca.pem\n  proxy: 'http://proxy.example:3128'\n",
        )
        .unwrap()
        .control_plane
        .unwrap();
        assert_eq!(c.url.host, "2001:db8::1");
        assert_eq!(c.url.authority(true), "[2001:db8::1]:8443");
        assert_eq!(c.url.to_string(), "https://[2001:db8::1]:8443");
        let p = c.proxy.unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.example", 3128));
        assert_eq!(p.to_string(), "http://proxy.example:3128");
        let c = parse("control_plane: {url: 'https://10.0.0.5:9443'}\n").unwrap();
        assert_eq!(
            c.control_plane.unwrap().url.authority(true),
            "10.0.0.5:9443"
        );
        // Origins: the default port is the same origin.
        let a = CpUrl::parse("https://cp.example").unwrap();
        assert!(a.same_origin(&CpUrl::parse("https://CP.example:443").unwrap()));
        assert!(!a.same_origin(&CpUrl::parse("https://cp.example:8443").unwrap()));
        assert!(!a.same_origin(&CpUrl::parse("https://cp2.example").unwrap()));
    }

    #[test]
    fn control_plane_block_errors() {
        let cases = [
            ("control_plane: {}\n", "control_plane.url: missing key"),
            (
                "control_plane: {url: 'http://cp.example'}\n",
                "control_plane.url: \"http://cp.example\" must start with https://",
            ),
            (
                "control_plane: {url: 'https://cp.example/'}\n",
                "must not have a path, query or fragment",
            ),
            (
                "control_plane: {url: 'https://cp.example/shrike'}\n",
                "must not have a path",
            ),
            (
                "control_plane: {url: 'https://cp.example?a=b'}\n",
                "must not have a path",
            ),
            (
                "control_plane: {url: 'https://cp.example#x'}\n",
                "must not have a path",
            ),
            (
                "control_plane: {url: 'https://user:pw@cp.example'}\n",
                "must not hold a user name or password",
            ),
            (
                "control_plane: {url: 'https://cp.example:0'}\n",
                "port that is not from 1 to 65535",
            ),
            (
                "control_plane: {url: 'https://cp.example:99999'}\n",
                "port that is not from 1 to 65535",
            ),
            (
                "control_plane: {url: 'https://cp.example:+1'}\n",
                "port that is not from 1 to 65535",
            ),
            (
                "control_plane: {url: 'https://'}\n",
                "has no valid host name",
            ),
            (
                "control_plane: {url: 'https://cp_example'}\n",
                "has no valid host name",
            ),
            (
                "control_plane: {url: 'https://-cp.example'}\n",
                "has no valid host name",
            ),
            ("control_plane: {url: 'https://[::1'}\n", "unclosed ["),
            (
                "control_plane: {url: 'https://[zz::1]'}\n",
                "invalid IPv6 address",
            ),
            (
                "control_plane: {url: 'https://cp.example', proxy: 'http://proxy'}\n",
                "control_plane.proxy: \"http://proxy\" must give a port",
            ),
            (
                "control_plane: {url: 'https://cp.example', proxy: 'https://proxy:3128'}\n",
                "must start with http://",
            ),
            (
                "control_plane: {url: 'https://cp.example', proxy: 'http://u:p@proxy:3128'}\n",
                "must not hold a user name",
            ),
            (
                "control_plane: {url: 'https://cp.example', proxy: 'http://proxy:3128/'}\n",
                "must not have a path",
            ),
            (
                "control_plane: {url: 'https://cp.example', ca_file: ca.pem}\n",
                "control_plane.ca_file: \"ca.pem\" must be an absolute path",
            ),
            (
                "control_plane: {url: 'https://cp.example', enrolment_token_file: token}\n",
                "control_plane.enrolment_token_file: \"token\" must be an absolute path",
            ),
            (
                "control_plane: {url: 'https://cp.example', token: x}\n",
                "control_plane.token: unknown key",
            ),
            (
                "control_plane: https://cp.example\n",
                "control_plane: must be a mapping",
            ),
        ];
        for (text, want) in cases {
            let e = parse(text).unwrap_err();
            assert!(e.0.contains(want), "{text:?}: {e}");
        }
    }

    /// An error never echoes a password given in a url (team 4, #242).
    #[test]
    fn errors_mask_the_userinfo_of_a_url() {
        for text in [
            "control_plane: {url: 'https://user:s3cret@cp.example'}\n",
            "control_plane: {url: 'https://cp.example', proxy: 'http://u:s3cret@proxy:3128'}\n",
        ] {
            let e = parse(text).unwrap_err().0;
            assert!(!e.contains("s3cret") && e.contains("***@"), "{text:?}: {e}");
        }
        assert_eq!(mask_userinfo("https://a:b@h:1/p@x"), "https://***@h:1/p@x");
        assert_eq!(mask_userinfo("https://h"), "https://h");
    }
}
