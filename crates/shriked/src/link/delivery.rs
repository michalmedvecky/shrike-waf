//! Configuration delivery, daemon side (C10 "Configuration delivery",
//! "Origins and clashes"): a `config_offer` is fetched (the bundle, then
//! the artifacts the store lacks), validated and activated through the
//! configuration manager as one revision with cause `delivery`, and
//! answered with `config_result`.
//!
//! Everything runs on the link thread: HTTP, hashing and file writes in
//! chunks, the bundle (at most 4 MiB) in memory, artifacts streamed to a
//! temporary file in the store. Only the activation, which builds engines,
//! runs on the blocking pool, one at a time (C10 principle 1).

use std::fs;
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::Context;
use super::credential::Store;
use super::status::{PEER_TEXT, Shared, peer_text};
use super::transport::{self, Bulk};
use crate::manager::{Delivered, ValidationError, WriteError};
use crate::resource::{CpSource, Kind, Resource, is_label};

/// The largest bundle (C10 "Limits").
pub const MAX_BUNDLE: u64 = 4 << 20;
/// The largest artifact (C10 "Limits", the C3 upload limit).
pub const MAX_ARTIFACT: u64 = 256 << 20;
/// `config_result.errors` items (C10 "Limits").
const MAX_ERRORS: usize = 100;
/// `429` or `503` answers in a row to one fetch before the offer fails.
const MAX_SLOWED: u32 = 10;
/// Dropped or stalled connections in a row, without a byte of progress,
/// before the offer fails.
const MAX_DROPS: u32 = 3;
/// Other `5xx` answers to one fetch before the offer fails (waits of 2, 4
/// and 8 times the backoff base: 14 s in all).
const MAX_SERVER_ERRORS: u32 = 3;
/// The longest `Retry-After` honoured within an offer.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
/// The largest problem body read from a refused fetch.
const MAX_PROBLEM: usize = 64 << 10;
/// The state file.
pub(super) const FILE: &str = "delivery.json";

/// A config set and its version (C10 `ConfigSetVersion`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetVersion {
    /// The config set.
    pub name: String,
    /// Its version.
    pub version: u64,
}

/// The config set that owns one delivered resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    /// The kind.
    pub kind: Kind,
    /// The name.
    pub name: String,
    /// The config set.
    pub config_set: String,
}

/// `state_dir/control-plane/delivery.json` (C10 rule 7): the active
/// delivery, and the control plane and instance it came from, so that a
/// new `url` or instance id resets it (enrolment rule 11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// `control_plane.url` of the delivery.
    pub url: String,
    /// The instance id it was delivered to.
    pub instance_id: String,
    /// The bundle's digest.
    pub digest: String,
    /// The config sets merged into it.
    pub config_sets: Vec<SetVersion>,
    /// The owning config set per kind and name.
    pub owners: Vec<Owner>,
}

impl State {
    /// C10 `Delivery`, for `hello` and `Status.control_plane.delivery`.
    pub fn to_json(&self) -> Value {
        json!({"digest": self.digest, "config_sets": self.config_sets})
    }

    /// Whether every resource this delivery owns is active as a delivered
    /// resource. A start that repairs the newest revision (#170) can leave
    /// one out; then the delivery is not what runs.
    pub fn complete(&self, active: &[(Kind, String)]) -> bool {
        self.owners
            .iter()
            .all(|o| active.iter().any(|(k, n)| *k == o.kind && *n == o.name))
    }
}

/// The active delivery, in memory, and its copy in [`Shared`] for
/// `Status.control_plane.delivery`. The activation sets it under the
/// configuration lock right after it writes `delivery.json`, so memory and
/// disk agree even when the offer is abandoned (the link drops) while the
/// activation runs.
#[derive(Clone)]
pub struct Held {
    state: Arc<Mutex<Option<State>>>,
    shared: Arc<Shared>,
}

impl Held {
    /// No delivery yet.
    pub fn new(shared: Arc<Shared>) -> Held {
        Held {
            state: Arc::default(),
            shared,
        }
    }

    /// The active delivery.
    pub fn get(&self) -> Option<State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Sets the active delivery.
    pub fn set(&self, state: Option<State>) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.shared
            .set_delivery(state.as_ref().map_or(Value::Null, State::to_json));
        *g = state;
    }
}

/// Reads `delivery.json`. Missing is `None`; unreadable or unparsable
/// counts as `null` (enrolment rule 13, logged). One for another `url` or
/// instance id is deleted (enrolment rule 11).
pub fn load(store: &Store, url: &str, instance_id: &str) -> Option<State> {
    let path = store.file(FILE);
    let state = match fs::read(&path) {
        Ok(b) => match serde_json::from_slice::<State>(&b) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(file = %path.display(), error = %e, "delivery state is corrupt; it counts as no delivery");
                return None;
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(file = %path.display(), error = %e, "delivery state cannot be read; it counts as no delivery");
            return None;
        }
    };
    if state.url != url || state.instance_id != instance_id {
        tracing::info!(
            file = %path.display(),
            was_url = state.url.as_str(),
            was_instance_id = state.instance_id.as_str(),
            "the control plane url or instance id changed; the delivery state is reset (the delivered resources stay until the next delivery)"
        );
        if let Err(e) = fs::remove_file(&path) {
            tracing::warn!(file = %path.display(), error = %e, "cannot delete the delivery state");
        }
        return None;
    }
    Some(state)
}

/// A `config_offer` body (C10 `ConfigOfferBody`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The envelope id.
    pub id: String,
    /// The bundle's digest.
    pub digest: String,
    /// The config sets, for logs and `Status`.
    pub config_sets: Vec<SetVersion>,
}

/// Reads a `config_offer`; unknown fields are ignored.
pub fn parse_offer(id: &str, body: &Value) -> Result<Offer, String> {
    let digest = body
        .get("digest")
        .and_then(Value::as_str)
        .filter(|d| hex_of(d).is_some())
        .ok_or("config_offer has no sha256 digest")?;
    let config_sets = match body.get("config_sets") {
        Some(v) => serde_json::from_value::<Vec<SetVersion>>(v.clone())
            .map_err(|_| "config_offer config_sets is not a list of {name, version}")?,
        None => Vec::new(),
    };
    Ok(Offer {
        id: id.to_owned(),
        digest: digest.to_owned(),
        config_sets: config_sets
            .into_iter()
            .map(|s| SetVersion {
                name: peer_text(&s.name, 64),
                version: s.version,
            })
            .collect(),
    })
}

/// The 64 hex digits of a `sha256:` digest.
fn hex_of(digest: &str) -> Option<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The answer to an offer (C10 `ConfigResultBody`).
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// `activated`, `unchanged`, `rejected`, `failed` or `superseded`.
    pub outcome: &'static str,
    /// The revision active afterwards; 0 for none.
    pub revision: u64,
    /// `activated`: the api resources delivered ones shadow.
    pub replaced: Vec<(Kind, String)>,
    /// `rejected`: the first 100 failures; `failed`: one.
    pub errors: Vec<Value>,
    /// Failures left out of `errors`.
    pub errors_omitted: usize,
}

impl Outcome {
    /// An outcome without errors.
    pub fn plain(outcome: &'static str, revision: u64) -> Outcome {
        Outcome {
            outcome,
            revision,
            replaced: Vec::new(),
            errors: Vec::new(),
            errors_omitted: 0,
        }
    }

    /// `failed` with one error.
    pub fn failed(revision: u64, message: String) -> Outcome {
        Outcome {
            errors: vec![json!({"path": "", "message": message})],
            ..Outcome::plain("failed", revision)
        }
    }

    fn rejected(revision: u64, errors: Vec<ValidationError>) -> Outcome {
        let omitted = errors.len().saturating_sub(MAX_ERRORS);
        Outcome {
            errors: errors.iter().take(MAX_ERRORS).map(error_json).collect(),
            errors_omitted: omitted,
            ..Outcome::plain("rejected", revision)
        }
    }

    /// The `config_result` body.
    pub fn body(&self) -> Value {
        let mut b = json!({
            "outcome": self.outcome,
            "revision": if self.revision == 0 { Value::Null } else { self.revision.into() },
        });
        if self.outcome == "activated" {
            b["replaced"] = self
                .replaced
                .iter()
                .map(|(k, n)| json!({"kind": k.as_str(), "name": n}))
                .collect();
        }
        if !self.errors.is_empty() {
            b["errors"] = self.errors.clone().into();
        }
        if self.errors_omitted > 0 {
            b["errors_omitted"] = self.errors_omitted.into();
        }
        b
    }
}

/// A C3 `ValidationError`.
fn error_json(e: &ValidationError) -> Value {
    let mut v = json!({"path": e.path, "message": e.message});
    if let Some(k) = e.kind {
        v["kind"] = k.as_str().into();
    }
    if let Some(n) = &e.name {
        v["name"] = n.as_str().into();
    }
    if let Some(f) = &e.file {
        v["file"] = f.display().to_string().into();
    }
    if let Some(l) = e.line {
        v["line"] = l.into();
    }
    v
}

fn invalid(path: impl Into<String>, message: impl Into<String>) -> ValidationError {
    ValidationError {
        kind: None,
        name: None,
        path: path.into(),
        message: message.into(),
        file: None,
        line: None,
    }
}

/// A parsed bundle (C10 `Bundle`).
#[derive(Debug)]
struct Bundle {
    resources: Vec<(Resource, String)>,
    /// `sha256:` artifacts: hex digest and size.
    artifacts: Vec<(String, u64)>,
}

/// Reads a bundle whose digest was checked; every problem is a
/// validation error with a JSON Pointer into the bundle. A resource's
/// `origin` is ignored (C10 rule 3).
fn parse_bundle(bytes: &[u8]) -> Result<Bundle, Vec<ValidationError>> {
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|e| vec![invalid("", format!("the bundle is not JSON: {e}"))])?;
    let mut errors = Vec::new();
    if v.get("format").and_then(Value::as_str) != Some("shrike-bundle") {
        errors.push(invalid("/format", "format must be shrike-bundle"));
    }
    if v.get("format_version").and_then(Value::as_u64) != Some(1) {
        errors.push(invalid(
            "/format_version",
            "format_version must be 1, the bundle format this daemon reads",
        ));
    }
    let mut resources = Vec::new();
    match v.get("resources").and_then(Value::as_array) {
        None => errors.push(invalid("/resources", "resources must be a list")),
        Some(list) => {
            for (i, item) in list.iter().enumerate() {
                let at = format!("/resources/{i}");
                let set = match item.get("config_set").and_then(Value::as_str) {
                    Some(s) if is_label(s) => s.to_owned(),
                    _ => {
                        errors.push(invalid(
                            format!("{at}/config_set"),
                            "config_set must be an RFC 1123 label",
                        ));
                        continue;
                    }
                };
                let Some(r) = item.get("resource") else {
                    errors.push(invalid(format!("{at}/resource"), "missing key"));
                    continue;
                };
                match Resource::from_json(r.clone()) {
                    Ok(res) => resources.push((res, set)),
                    Err(issue) => errors.push(ValidationError {
                        kind: r.get("kind").and_then(Value::as_str).and_then(Kind::parse),
                        name: r.get("name").and_then(Value::as_str).map(str::to_owned),
                        ..invalid(format!("{at}/resource{}", issue.path), issue.message)
                    }),
                }
            }
        }
    }
    let mut artifacts = Vec::new();
    match v.get("artifacts").and_then(Value::as_array) {
        None => errors.push(invalid("/artifacts", "artifacts must be a list")),
        Some(list) => {
            for (i, a) in list.iter().enumerate() {
                let at = format!("/artifacts/{i}");
                let Some(h) = a.get("ref").and_then(Value::as_str).and_then(hex_of) else {
                    errors.push(invalid(format!("{at}/ref"), "ref must be a sha256: digest"));
                    continue;
                };
                match a.get("size_bytes").and_then(Value::as_u64) {
                    Some(n) if (1..=MAX_ARTIFACT).contains(&n) => {
                        if !artifacts.iter().any(|(x, _)| x == h) {
                            artifacts.push((h.to_owned(), n));
                        }
                    }
                    _ => errors.push(invalid(
                        format!("{at}/size_bytes"),
                        format!("size_bytes must be from 1 to {MAX_ARTIFACT} (256 MiB)"),
                    )),
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(Bundle {
            resources,
            artifacts,
        })
    } else {
        Err(errors)
    }
}

/// Free bytes for an unprivileged user on the file system of `dir`.
#[allow(unsafe_code)]
fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("the path has a NUL byte"))?;
    // SAFETY: `statvfs` only writes the struct it is given, which is
    // zeroed plain data, and reads the NUL-terminated path, which lives
    // until the call returns.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Why a fetch attempt is tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Again {
    /// `429` or `503`: the control plane asks to slow down.
    Slowed,
    /// The connection dropped, ended early or stalled (no byte for the
    /// no-progress limit): resumed with `Range`.
    Dropped,
    /// Another `5xx` (`500`, `502`, `504`, ...): retried a few times, as
    /// only a repeated one is persistent (dev-docs/control-plane.md).
    Server,
}

/// One fetch attempt's end.
enum Step {
    /// Done.
    Done,
    /// Try again, after `wait` (`Retry-After`) if given.
    Retry {
        again: Again,
        wait: Option<Duration>,
        why: String,
    },
    /// The offer fails.
    Fail(String),
}

impl Step {
    fn dropped(why: String) -> Step {
        Step::Retry {
            again: Again::Dropped,
            wait: None,
            why,
        }
    }
}

/// Retries within one offer (#239): `429` and `503` honour `Retry-After`;
/// a dropped or stalled connection resumes; another `5xx` is retried with
/// backoff; only persistent failures end the offer.
struct Retries {
    base: Duration,
    slowed: u32,
    drops: u32,
    server: u32,
}

impl Retries {
    fn new(base: Duration) -> Retries {
        Retries {
            base,
            slowed: 0,
            drops: 0,
            server: 0,
        }
    }

    /// Waits before the next attempt, or says why the offer fails.
    async fn next(
        &mut self,
        again: Again,
        progressed: bool,
        wait: Option<Duration>,
        why: String,
    ) -> Result<(), String> {
        if again != Again::Slowed {
            self.slowed = 0;
        }
        let wait = match again {
            Again::Slowed => {
                self.slowed += 1;
                if self.slowed > MAX_SLOWED {
                    return Err(format!("{why}; {MAX_SLOWED} retries did not help"));
                }
                wait.unwrap_or(self.base).min(MAX_RETRY_AFTER)
            }
            Again::Dropped => {
                if progressed {
                    self.drops = 0;
                }
                self.drops += 1;
                if self.drops > MAX_DROPS {
                    return Err(format!("{why}; {MAX_DROPS} retries made no progress"));
                }
                wait.unwrap_or(self.base * self.drops)
            }
            Again::Server => {
                self.server += 1;
                if self.server > MAX_SERVER_ERRORS {
                    return Err(format!("{why}; {MAX_SERVER_ERRORS} retries did not help"));
                }
                wait.unwrap_or(self.base * (1 << self.server))
                    .min(MAX_RETRY_AFTER)
            }
        };
        tracing::debug!(
            why = why.as_str(),
            wait_ms = wait.as_millis() as u64,
            "delivery fetch retried"
        );
        tokio::time::sleep(wait).await;
        Ok(())
    }
}

/// Removes a temporary file unless disarmed: an offer that ends, is
/// superseded or abandoned leaves none (C10 rule 1).
struct TempFile(Option<PathBuf>);

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Handles one offer. `committing` is set while the activation runs: a
/// newer offer then waits for it rather than superseding it. Dropping the
/// future abandons the offer (a fetch stops, its temporary file goes).
pub async fn handle(
    ctx: &Context,
    bearer: &str,
    offer: Offer,
    committing: Arc<AtomicBool>,
) -> Outcome {
    let revision = (ctx.sources.revision)();
    let url = ctx.endpoint.url.to_string();
    let Some(instance_id) = ctx.instance_id() else {
        return Outcome::failed(revision, "no instance id yet".into());
    };
    // The shortcut only while what the delivery owns is all active (a
    // start repair, #170, may have left some out: then it is fetched and
    // activated again).
    let held = ctx.delivery.get();
    if held
        .as_ref()
        .is_some_and(|s| s.digest == offer.digest && s.complete(&ctx.manager.delivered()))
    {
        return Outcome::plain("unchanged", revision);
    }
    let f = Fetcher { ctx, bearer };
    let bytes = match f.bundle(&offer.digest).await {
        Ok(b) => b,
        Err(m) => return Outcome::failed(revision, m),
    };
    let bundle = match parse_bundle(&bytes) {
        Ok(b) => b,
        Err(errors) => return Outcome::rejected(revision, errors),
    };
    drop(bytes);
    if let Err(m) = f.artifacts(&bundle.artifacts).await {
        return Outcome::failed(revision, m);
    }
    // The activation: on the blocking pool, under the configuration lock;
    // the state file is written under the same lock (C10 rule 7: the
    // revision first, then delivery.json).
    let owners: Vec<Owner> = bundle
        .resources
        .iter()
        .map(|(r, set)| Owner {
            kind: r.kind(),
            name: r.name().to_owned(),
            config_set: set.clone(),
        })
        .collect();
    let state = State {
        url: url.clone(),
        instance_id,
        digest: offer.digest.clone(),
        config_sets: offer.config_sets.clone(),
        owners,
    };
    let resources: Vec<(Resource, CpSource)> = bundle
        .resources
        .into_iter()
        .map(|(r, config_set)| {
            (
                r,
                CpSource {
                    url: url.clone(),
                    config_set,
                },
            )
        })
        .collect();
    let manager = Arc::clone(&ctx.manager);
    let store = ctx.store.clone();
    let held = ctx.delivery.clone();
    committing.store(true, Ordering::SeqCst);
    // The state in memory is set with the file, under the configuration
    // lock: an offer abandoned while this runs still leaves both right.
    let done = tokio::task::spawn_blocking(move || {
        manager.deliver(resources, move |_: &Delivered| {
            let json = serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?;
            store.write(FILE, &json)?;
            held.set(Some(state));
            Ok(())
        })
    })
    .await;
    committing.store(false, Ordering::SeqCst);
    let revision = (ctx.sources.revision)();
    match done {
        Ok(Ok(d)) => Outcome {
            replaced: if d.activated { d.replaced } else { Vec::new() },
            ..Outcome::plain(
                if d.activated {
                    "activated"
                } else {
                    "unchanged"
                },
                d.result.revision,
            )
        },
        Ok(Err(WriteError::Invalid(errors))) => Outcome::rejected(revision, errors),
        Ok(Err(e)) => Outcome::failed(revision, format!("activating the bundle failed: {e}")),
        Err(e) => Outcome::failed(revision, format!("activating the bundle failed: {e}")),
    }
}

/// The bulk fetches of one offer.
struct Fetcher<'a> {
    ctx: &'a Context,
    bearer: &'a str,
}

/// How a body chunk read ended without a chunk.
enum Read {
    /// No byte for the no-progress limit.
    Stalled,
    /// The connection failed.
    Dropped(String),
}

impl Fetcher<'_> {
    fn at(&self, path: &str) -> String {
        format!("GET {}{path}", self.ctx.endpoint.url)
    }

    /// Opens a connection and sends `GET path`.
    async fn get(&self, path: &str, range: Option<u64>) -> Result<Bulk, String> {
        let limit = self.ctx.timings.connect;
        let tls = transport::open(&self.ctx.endpoint, limit)
            .await
            .map_err(|f| f.message)?;
        transport::get(tls, &self.ctx.endpoint.url, path, self.bearer, range, limit).await
    }

    /// The next body chunk; `None` at the end.
    async fn chunk(&self, bulk: &mut Bulk) -> Result<Option<Bytes>, Read> {
        loop {
            match tokio::time::timeout(self.ctx.timings.no_progress, bulk.body.frame()).await {
                Err(_) => return Err(Read::Stalled),
                Ok(None) => return Ok(None),
                Ok(Some(Err(e))) => return Err(Read::Dropped(e.to_string())),
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    fn stalled(&self, path: &str) -> String {
        format!(
            "{} made no progress for {}",
            self.at(path),
            transport::seconds(self.ctx.timings.no_progress)
        )
    }

    /// The step a status other than the expected ones means.
    async fn refused(&self, path: &str, mut bulk: Bulk) -> Step {
        let status = bulk.status;
        let retry = bulk.retry_after;
        let body = tokio::time::timeout(
            self.ctx.timings.connect,
            http_body_util::Limited::new(&mut bulk.body, MAX_PROBLEM).collect(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .map(|c| c.to_bytes())
        .unwrap_or_default();
        let detail = transport::problem_detail(&body);
        let said = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        let at = self.at(path);
        match status {
            429 | 503 => Step::Retry {
                again: Again::Slowed,
                wait: retry,
                why: format!("{at} answered {status}{said}"),
            },
            500..=599 => Step::Retry {
                again: Again::Server,
                wait: retry,
                why: format!("{at} answered {status}{said}"),
            },
            404 => Step::Fail(format!(
                "{at} answered 404{said}: the control plane does not serve it for this offer (no longer the outstanding offer, or deleted)"
            )),
            401 => Step::Fail(format!(
                "{at} rejected this instance's credential (401){said}"
            )),
            300..=399 => Step::Fail(format!(
                "{at} answered {status}, a redirect, which the daemon never follows"
            )),
            _ => Step::Fail(format!("{at} answered {status}{said}")),
        }
    }

    /// `GET /v1/link/bundles/<digest>`: at most 4 MiB, SHA-256 checked.
    async fn bundle(&self, digest: &str) -> Result<Vec<u8>, String> {
        let path = format!("/v1/link/bundles/{digest}");
        let mut retries = Retries::new(self.ctx.timings.base);
        loop {
            match self.bundle_once(&path, digest).await {
                Ok(b) => return Ok(b),
                Err(Step::Retry { again, wait, why }) => {
                    retries.next(again, false, wait, why).await?;
                }
                Err(Step::Fail(m)) => return Err(m),
                Err(Step::Done) => unreachable!("bundle_once returns the bytes"),
            }
        }
    }

    async fn bundle_once(&self, path: &str, digest: &str) -> Result<Vec<u8>, Step> {
        let mut bulk = self.get(path, None).await.map_err(Step::dropped)?;
        if bulk.status != 200 {
            return Err(self.refused(path, bulk).await);
        }
        let too_big = |n: u64| {
            Step::Fail(format!(
                "{} sent a bundle of {n} bytes or more, over the 4 MiB limit",
                self.at(path)
            ))
        };
        if let Some(n) = bulk.content_length.filter(|n| *n > MAX_BUNDLE) {
            return Err(too_big(n));
        }
        let mut bytes = Vec::with_capacity(bulk.content_length.unwrap_or(0) as usize);
        loop {
            match self.chunk(&mut bulk).await {
                Ok(Some(c)) => {
                    if (bytes.len() + c.len()) as u64 > MAX_BUNDLE {
                        return Err(too_big((bytes.len() + c.len()) as u64));
                    }
                    bytes.extend_from_slice(&c);
                }
                Ok(None) => break,
                Err(Read::Stalled) => return Err(Step::dropped(self.stalled(path))),
                Err(Read::Dropped(e)) => {
                    return Err(Step::dropped(format!("{} failed: {e}", self.at(path))));
                }
            }
        }
        let got = hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
        if Some(got.as_str()) != hex_of(digest) {
            return Err(Step::Fail(format!(
                "{} sent a bundle with digest sha256:{got}, not the one offered",
                self.at(path)
            )));
        }
        Ok(bytes)
    }

    /// Fetches the artifacts the store lacks, after checking the space
    /// they need (C10 rule 1).
    async fn artifacts(&self, list: &[(String, u64)]) -> Result<(), String> {
        let dir = self.ctx.artifacts_dir.as_path();
        let missing: Vec<&(String, u64)> = list
            .iter()
            .filter(|(h, _)| !dir.join(h).is_file())
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let needed: u64 = missing.iter().map(|(_, n)| n).sum();
        let free = free_bytes(dir)
            .map_err(|e| format!("cannot read the free space of {}: {e}", dir.display()))?;
        let min = self.ctx.timings.free_space_min;
        if free < needed.saturating_add(min) {
            return Err(format!(
                "not enough free space in {}: the artifacts need {needed} bytes and {free} bytes are free, but {min} bytes must stay free after a fetch; free space or grow the file system",
                dir.display()
            ));
        }
        for (h, size) in missing {
            self.artifact(h, *size).await?;
        }
        Ok(())
    }

    /// Streams one artifact into the store: a temporary file, resumed
    /// with `Range` after a dropped connection, verified, renamed.
    async fn artifact(&self, h: &str, size: u64) -> Result<(), String> {
        let store = &self.ctx.artifacts;
        let (path, file) = store.temp_file().map_err(|e| {
            format!(
                "cannot create a temporary file in {}: {e}",
                self.ctx.artifacts_dir.display()
            )
        })?;
        let mut guard = TempFile(Some(path.clone()));
        let mut part = Part {
            file,
            held: 0,
            hash: ring::digest::Context::new(&ring::digest::SHA256),
            size,
        };
        let url_path = format!("/v1/link/artifacts/sha256:{h}");
        let mut retries = Retries::new(self.ctx.timings.base);
        loop {
            let before = part.held;
            match self.artifact_once(&url_path, &mut part).await {
                Step::Done => break,
                Step::Retry { again, wait, why } => {
                    retries.next(again, part.held > before, wait, why).await?;
                }
                Step::Fail(m) => return Err(m),
            }
        }
        let got = hex(part.hash.finish().as_ref());
        if got != h {
            return Err(format!(
                "{} sent bytes with digest sha256:{got}",
                self.at(&url_path)
            ));
        }
        let Part { file, .. } = part;
        let store2 = Arc::clone(store);
        let (hh, p) = (h.to_owned(), path.clone());
        let at = self.at(&url_path);
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            file.sync_all().map_err(|e| write_error(&at, &e))?;
            store2
                .commit(&p, &hh)
                .map(|_| ())
                .map_err(|e| format!("cannot store artifact sha256:{hh}: {e}"))
        })
        .await
        .map_err(|e| format!("storing artifact sha256:{h} failed: {e}"))??;
        guard.0 = None;
        tracing::info!(
            artifact = format!("sha256:{h}"),
            size,
            "artifact fetched from the control plane"
        );
        Ok(())
    }

    async fn artifact_once(&self, path: &str, part: &mut Part) -> Step {
        let range = (part.held > 0).then_some(part.held);
        let mut bulk = match self.get(path, range).await {
            Ok(b) => b,
            Err(why) => return Step::dropped(why),
        };
        let at = self.at(path);
        match bulk.status {
            200 => {
                if part.held > 0
                    && let Err(e) = part.restart()
                {
                    return Step::Fail(write_error(&at, &e));
                }
            }
            206 => {
                let first = bulk
                    .content_range
                    .as_deref()
                    .and_then(|r| r.strip_prefix("bytes "))
                    .and_then(|r| r.split_once('-'))
                    .and_then(|(a, _)| a.parse::<u64>().ok());
                if first != Some(part.held) {
                    if let Err(e) = part.restart() {
                        return Step::Fail(write_error(&at, &e));
                    }
                    return Step::Retry {
                        again: Again::Dropped,
                        wait: Some(Duration::ZERO),
                        why: format!("{at} answered 206 not from byte {}", part.held),
                    };
                }
            }
            416 => {
                // #239: `bytes */<size>` equal to the bytes held means the
                // artifact is complete: verify it now.
                let total = bulk
                    .content_range
                    .as_deref()
                    .and_then(|r| r.strip_prefix("bytes */"))
                    .and_then(|n| n.parse::<u64>().ok());
                if total == Some(part.held) && part.held == part.size {
                    return Step::Done;
                }
                if let Err(e) = part.restart() {
                    return Step::Fail(write_error(&at, &e));
                }
                return Step::Retry {
                    again: Again::Dropped,
                    wait: Some(Duration::ZERO),
                    why: format!("{at} answered 416; fetching from byte 0"),
                };
            }
            _ => return self.refused(path, bulk).await,
        }
        loop {
            match self.chunk(&mut bulk).await {
                Ok(Some(c)) => {
                    let n = c.len() as u64;
                    if part.held + n > part.size {
                        return Step::Fail(format!(
                            "{at} sent more than the {} bytes the bundle gives",
                            part.size
                        ));
                    }
                    if let Err(e) = part.file.write_all(&c) {
                        return Step::Fail(write_error(&at, &e));
                    }
                    part.hash.update(&c);
                    part.held += n;
                }
                Ok(None) if part.held == part.size => return Step::Done,
                Ok(None) => {
                    return Step::dropped(format!(
                        "{at} ended after {} of {} bytes",
                        part.held, part.size
                    ));
                }
                Err(Read::Stalled) => return Step::dropped(self.stalled(path)),
                Err(Read::Dropped(e)) => {
                    return Step::dropped(format!(
                        "{at} failed after {} of {} bytes: {e}",
                        part.held, part.size
                    ));
                }
            }
        }
    }
}

/// A partly fetched artifact.
struct Part {
    file: fs::File,
    held: u64,
    hash: ring::digest::Context,
    size: u64,
}

impl Part {
    /// Starts again from byte 0.
    fn restart(&mut self) -> std::io::Result<()> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.held = 0;
        self.hash = ring::digest::Context::new(&ring::digest::SHA256);
        Ok(())
    }
}

/// A write error; a full disk says so (C10 rule 1: `failed`).
fn write_error(at: &str, e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(28 | 122) => format!(
            "the disk is full while storing what {at} sent ({e}); free space and the control plane offers it again"
        ),
        _ => format!(
            "cannot store what {at} sent: {}",
            peer_text(&e.to_string(), PEER_TEXT)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_are_checked_with_paths() {
        let ok = json!({"format": "shrike-bundle", "format_version": 1,
            "resources": [{"config_set": "prod", "resource": {"kind": "Site", "name": "a", "policy": "p", "origin": "api"}}],
            "artifacts": [{"ref": format!("sha256:{}", "a".repeat(64)), "size_bytes": 3}]});
        let b = parse_bundle(ok.to_string().as_bytes()).unwrap();
        assert_eq!(b.resources.len(), 1);
        assert_eq!(b.resources[0].1, "prod");
        assert_eq!(b.artifacts, [("a".repeat(64), 3)]);
        let bad = json!({"format": "x", "format_version": 2,
            "resources": [{"config_set": "Prod", "resource": {}},
                          {"config_set": "p", "resource": {"kind": "Site", "name": "a", "polcy": "p"}}],
            "artifacts": [{"ref": "builtin:x", "size_bytes": 1}, {"ref": format!("sha256:{}", "b".repeat(64)), "size_bytes": 0}]});
        let e = parse_bundle(bad.to_string().as_bytes()).unwrap_err();
        let paths: Vec<&str> = e.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/format",
                "/format_version",
                "/resources/0/config_set",
                "/resources/1/resource/polcy",
                "/artifacts/0/ref",
                "/artifacts/1/size_bytes"
            ]
        );
        assert_eq!(e[3].kind, Some(Kind::Site));
        assert!(parse_bundle(b"not json").is_err());
    }

    #[test]
    fn offers_and_results() {
        let id = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";
        let d = format!("sha256:{}", "c".repeat(64));
        let o = parse_offer(
            id,
            &json!({"digest": d, "size_bytes": 9, "config_sets": [{"name": "prod", "version": 3}], "x": 1}),
        )
        .unwrap();
        assert_eq!(
            o.config_sets,
            [SetVersion {
                name: "prod".into(),
                version: 3
            }]
        );
        assert!(parse_offer(id, &json!({"digest": "md5:x"})).is_err());
        let r = Outcome::rejected(
            4,
            (0..105)
                .map(|i| invalid(format!("/resources/{i}"), "bad"))
                .collect(),
        );
        let b = r.body();
        assert_eq!(b["outcome"], "rejected");
        assert_eq!(b["revision"], 4);
        assert_eq!(b["errors"].as_array().unwrap().len(), 100);
        assert_eq!(b["errors_omitted"], 5);
        assert!(b.get("replaced").is_none());
        let a = Outcome {
            replaced: vec![(Kind::Site, "default".into())],
            ..Outcome::plain("activated", 5)
        };
        assert_eq!(
            a.body()["replaced"],
            json!([{"kind": "Site", "name": "default"}])
        );
        assert!(Outcome::plain("unchanged", 0).body()["revision"].is_null());
    }

    #[test]
    fn free_space_is_read() {
        assert!(free_bytes(Path::new("/")).unwrap() > 0);
        assert!(free_bytes(Path::new("/no/such/dir")).is_err());
    }
}
