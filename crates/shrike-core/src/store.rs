//! Services the daemon provides to engines through
//! [`EngineDeps`](crate::EngineDeps): state, artifacts and metrics (spec
//! 4.1).
//!
//! These are traits only. The daemon implements them; tests implement fakes.
//! They are kept as small as the MVP engines need.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The error of a [`StateStore`] or [`ArtifactStore`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    message: Cow<'static, str>,
}

impl StoreError {
    /// An error with a message in the shape of `dev-docs/conventions.md`
    /// (what failed, where, what to do; lowercase, no trailing period).
    pub fn new(message: impl Into<Cow<'static, str>>) -> Self {
        StoreError {
            message: message.into(),
        }
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

/// Byte key/value state that outlives an engine instance, such as learned
/// profiles and counters (spec 4.1 rule 3).
///
/// The store handed to an engine is scoped to its engine config name: two
/// configs never see each other's keys, and a new instance built for the same
/// config sees the keys of the previous one. Engines MUST NOT write files
/// anywhere else.
///
/// The methods are synchronous and may do disk I/O. Engines call them only
/// in [`EngineFactory::build`](crate::EngineFactory::build) and
/// [`Engine::observe`](crate::Engine::observe), never in
/// [`Engine::inspect`](crate::Engine::inspect) (spec 4.1 rule 6: no blocking
/// calls on the request path).
pub trait StateStore: Send + Sync {
    /// The value stored under `key`, or `None`.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;
    /// Stores `value` under `key`, replacing any previous value.
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), StoreError>;
    /// Removes `key`. Removing a missing key is not an error.
    fn delete(&self, key: &[u8]) -> Result<(), StoreError>;
}

/// A SHA-256 digest. Displays and parses as 64 lowercase hex digits.
///
/// The API and metric labels (such as the `digest` label of
/// `shrike_ml_model_info`) use the prefixed form `sha256:<hex>`, which is how
/// [`ArtifactRef::Sha256`] displays.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(pub [u8; 32]);

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

impl FromStr for Sha256Digest {
    type Err = InvalidArtifactRef;

    /// Parses exactly 64 lowercase hex digits.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        fn nibble(c: u8) -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            }
        }
        let b = s.as_bytes();
        if b.len() != 64 {
            return Err(InvalidArtifactRef::new(s));
        }
        let mut out = [0u8; 32];
        for (o, &[hi, lo]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
            match (nibble(hi), nibble(lo)) {
                (Some(hi), Some(lo)) => *o = hi << 4 | lo,
                _ => return Err(InvalidArtifactRef::new(s)),
            }
        }
        Ok(Sha256Digest(out))
    }
}

/// A reference to an artifact (spec 6.6), as written in engine configs.
///
/// Two forms: `builtin:<name>` for artifacts shipped in the packages, and
/// `sha256:<64 lowercase hex digits>` for uploaded ones. A builtin name is an
/// RFC 1123 label, like every other name an operator sees (lowercase letters,
/// digits and `-`, at most 63 bytes, not starting or ending with `-`).
///
/// Displays, parses and serializes as that string.
///
/// ```
/// use shrike_core::ArtifactRef;
/// let r: ArtifactRef = "builtin:general".parse().unwrap();
/// assert_eq!(r, ArtifactRef::Builtin("general".into()));
/// assert_eq!(r.to_string(), "builtin:general");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ArtifactRef {
    /// A packaged artifact, by name. Parsing guarantees a valid name; a
    /// store rejects an invalid one built by hand.
    Builtin(String),
    /// An uploaded artifact, by digest.
    Sha256(Sha256Digest),
}

fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

impl FromStr for ArtifactRef {
    type Err = InvalidArtifactRef;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(name) = s.strip_prefix("builtin:") {
            if is_label(name) {
                return Ok(ArtifactRef::Builtin(name.to_owned()));
            }
        } else if let Some(hex) = s.strip_prefix("sha256:") {
            return hex
                .parse()
                .map(ArtifactRef::Sha256)
                .map_err(|_| InvalidArtifactRef::new(s));
        }
        Err(InvalidArtifactRef::new(s))
    }
}

impl fmt::Display for ArtifactRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArtifactRef::Builtin(name) => write!(f, "builtin:{name}"),
            ArtifactRef::Sha256(digest) => write!(f, "sha256:{digest}"),
        }
    }
}

impl Serialize for ArtifactRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ArtifactRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The error returned for a string that is not a valid [`ArtifactRef`] or
/// [`Sha256Digest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidArtifactRef(String);

impl InvalidArtifactRef {
    fn new(s: &str) -> Self {
        // Bounded, because the input may come from an API request.
        InvalidArtifactRef(s.chars().take(80).collect())
    }
}

impl fmt::Display for InvalidArtifactRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid artifact reference {:?}: expected builtin:<name> or sha256:<64 lowercase hex digits>",
            self.0
        )
    }
}

impl std::error::Error for InvalidArtifactRef {}

/// The contents of an artifact, verified against its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// The SHA-256 digest of `contents`.
    pub digest: Sha256Digest,
    /// The whole file. Shared, so that instances built from the same
    /// artifact do not copy it.
    pub contents: Arc<[u8]>,
}

/// Read-only access to artifacts: model bundles in the MVP, rulesets later
/// (spec 6.6).
///
/// The store verifies the digest before it returns contents (spec 12.1), so
/// an engine never sees a corrupt artifact. For a `builtin:` artifact the
/// expected digest comes from the list installed with the packages. Synchronous; called in
/// [`EngineFactory::build`](crate::EngineFactory::build) only.
pub trait ArtifactStore: Send + Sync {
    /// Opens the artifact `reference` names. Fails if it does not exist, or
    /// if its contents do not match its digest.
    fn open(&self, reference: &ArtifactRef) -> Result<Artifact, StoreError>;

    /// The size in bytes of the artifact `reference` names, without reading
    /// it, so that an engine can refuse one that is too large before it is
    /// read into memory. `Ok(None)` when the store cannot tell (the
    /// default); then the engine checks the size after [`open`](Self::open).
    fn size(&self, reference: &ArtifactRef) -> Result<Option<u64>, StoreError> {
        let _ = reference;
        Ok(None)
    }
}

/// The error of a [`MetricsRegistry`] registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsError {
    message: Cow<'static, str>,
}

impl MetricsError {
    /// An error with a message, such as
    /// `metric shrike_ml_x_total already registered as a gauge`.
    pub fn new(message: impl Into<Cow<'static, str>>) -> Self {
        MetricsError {
            message: message.into(),
        }
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for MetricsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MetricsError {}

/// A counter series. Updating it never blocks and never fails.
pub trait Counter: Send + Sync {
    /// Adds `value`.
    fn inc_by(&self, value: u64);
    /// Adds one.
    fn inc(&self) {
        self.inc_by(1);
    }
}

/// A gauge series. Updating it never blocks and never fails.
pub trait Gauge: Send + Sync {
    /// Sets the value.
    fn set(&self, value: f64);
}

/// A histogram series. Updating it never blocks and never fails.
pub trait Histogram: Send + Sync {
    /// Records one observation.
    fn observe(&self, value: f64);
}

/// Registers an engine's own metrics (spec 4.1 rule 4, 6.8, 9.6).
///
/// Each call registers one series, a metric name with fixed label values,
/// and returns a handle to update it. An engine registers its series in
/// [`EngineFactory::build`](crate::EngineFactory::build), keeps the handles,
/// and updates them on the request path without any lookup.
///
/// Rules for callers:
///
/// - `name` is the full Prometheus name and starts with `shrike_<kind>_`,
///   where `<kind>` is the engine kind, such as `shrike_ml_fields_total`.
/// - Label values come only from configuration, from an artifact the config
///   references (such as a model's name and version), or from a fixed set in
///   the engine's code; never from request data, so cardinality stays
///   bounded (spec 6.8).
/// - Every series of one metric uses the same help text and label names.
/// - Handles are kept inside the instance only (never in a `static` or a
///   structure that outlives it), because they decide when a series goes
///   away.
///
/// Lifecycle (rules for implementations):
///
/// - The registry passed to a build is scoped to that build. Series it
///   registers are staged: they appear in `/metrics` only once the instance
///   is activated.
/// - If the build is not activated (a dry run, a rejected change set, a
///   failed build), its staged series are discarded.
/// - When an activated instance is dropped (replaced or removed), its series
///   are removed from `/metrics`, unless the instance that replaced it
///   registered the same series, which then continues with its value. In
///   practice: a series lives while a handle to it from an activated build
///   exists.
///
/// Other rules for implementations:
///
/// - The registry handed to an engine is scoped to its engine config: it adds
///   the label `config` with the config name to every series, so that two
///   configs of the same kind do not share series.
/// - Registering a series that exists returns a handle to it, because every
///   config change builds a new instance that registers again (spec 4.1
///   rule 1).
/// - A name outside the engine's prefix, an invalid name, or a clash in type,
///   help or label names is a [`MetricsError`].
pub trait MetricsRegistry: Send + Sync {
    /// Registers a counter series. `labels` are `(name, value)` pairs.
    fn counter(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError>;

    /// Registers a gauge series. `labels` are `(name, value)` pairs.
    fn gauge(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<dyn Gauge>, MetricsError>;

    /// Registers a histogram series with the given bucket upper bounds, in
    /// increasing order. `labels` are `(name, value)` pairs.
    fn histogram(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        buckets: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn digest_round_trips() {
        let d: Sha256Digest = HEX.parse().unwrap();
        assert_eq!(d.0[0], 0x01);
        assert_eq!(d.0[31], 0xef);
        assert_eq!(d.to_string(), HEX);
        assert_eq!(format!("{d:?}"), format!("Sha256Digest({HEX})"));
    }

    #[test]
    fn digest_rejects_bad_hex() {
        let upper = HEX.to_uppercase();
        let short = &HEX[..63];
        let long = format!("{HEX}0");
        let non_hex = HEX.replacen('0', "g", 1);
        let non_ascii = format!("é{}", &HEX[2..]);
        for bad in [
            "",
            short,
            long.as_str(),
            upper.as_str(),
            non_hex.as_str(),
            non_ascii.as_str(),
        ] {
            assert!(bad.parse::<Sha256Digest>().is_err(), "{bad}");
        }
    }

    #[test]
    fn artifact_ref_parses_both_forms() {
        let b: ArtifactRef = "builtin:general".parse().unwrap();
        assert_eq!(b, ArtifactRef::Builtin("general".into()));
        assert_eq!(b.to_string(), "builtin:general");

        let s: ArtifactRef = format!("sha256:{HEX}").parse().unwrap();
        assert_eq!(s, ArtifactRef::Sha256(HEX.parse().unwrap()));
        assert_eq!(s.to_string(), format!("sha256:{HEX}"));

        let max = format!("builtin:{}", "a".repeat(63));
        assert!(max.parse::<ArtifactRef>().is_ok());
        assert!("builtin:model-2".parse::<ArtifactRef>().is_ok());
    }

    #[test]
    fn artifact_ref_rejects_other_strings() {
        let too_long = format!("builtin:{}", "a".repeat(64));
        let upper_hex = format!("sha256:{}", HEX.to_uppercase());
        let short_hex = format!("sha256:{}", &HEX[..10]);
        for bad in [
            "",
            "general",
            "builtin:",
            "builtin:General",
            "builtin:-a",
            "builtin:a-",
            "builtin:a/b",
            "builtin:a_b",
            "file:/etc/passwd",
            "sha256:",
            too_long.as_str(),
            upper_hex.as_str(),
            short_hex.as_str(),
        ] {
            let err = bad.parse::<ArtifactRef>().unwrap_err();
            assert!(
                err.to_string().starts_with("invalid artifact reference"),
                "{bad}"
            );
        }
    }

    #[test]
    fn artifact_ref_error_is_bounded() {
        let huge = "x".repeat(10_000);
        let err = huge.parse::<ArtifactRef>().unwrap_err();
        assert!(err.to_string().len() < 250);
    }

    #[test]
    fn artifact_ref_serde() {
        let r = ArtifactRef::Builtin("general".into());
        assert_eq!(serde_json::to_string(&r).unwrap(), "\"builtin:general\"");
        let back: ArtifactRef = serde_json::from_str(&format!("\"sha256:{HEX}\"")).unwrap();
        assert!(matches!(back, ArtifactRef::Sha256(_)));
        assert!(serde_json::from_str::<ArtifactRef>("\"builtin:\"").is_err());
    }

    #[test]
    fn errors_carry_messages() {
        let e = StoreError::new("artifact builtin:x not found");
        assert_eq!(e.message(), "artifact builtin:x not found");
        assert_eq!(e.to_string(), e.message());
        let m = MetricsError::new(String::from("clash"));
        assert_eq!(m.message(), "clash");
        assert_eq!(m.to_string(), "clash");
    }

    #[test]
    fn counter_inc_defaults_to_inc_by_one() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct C(AtomicU64);
        impl Counter for C {
            fn inc_by(&self, v: u64) {
                self.0.fetch_add(v, Ordering::Relaxed);
            }
        }
        let c = C(AtomicU64::new(0));
        c.inc();
        c.inc_by(2);
        assert_eq!(c.0.load(Ordering::Relaxed), 3);
    }
}
