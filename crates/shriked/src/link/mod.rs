//! The link to a control plane (contract C10), daemon side: enrolment, the
//! WebSocket link with `hello`, liveness, `status`, the reconnect rules and
//! configuration delivery (`delivery`).
//!
//! It runs on its own thread with its own current-thread runtime, like the
//! observer (`dev-docs/daemon.md`): TLS, JSON and file writes happen there,
//! never on the request runtime, and no link state or failure reaches a
//! verdict (C10 principle 1). The admin API reads [`Shared`] for
//! `Status.control_plane` and the C8 metrics.

mod backoff;
mod credential;
mod delivery;
mod session;
pub mod status;
mod transport;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::watch;

pub use status::{Code, Shared, State};

/// `state_dir/control-plane/delivery.json`, the active delivery.
pub fn delivery_file(state_dir: &std::path::Path) -> std::path::PathBuf {
    state_dir.join("control-plane").join(delivery::FILE)
}

use backoff::{Backoff, Wait};
use credential::{Active, Plan, Store};
use session::{End, close, sleep_or_stop};
use transport::{Endpoint, Failure};

use crate::config::{ControlPlane, Instance};

/// ULIDs for message ids, and their check.
pub(crate) mod ids {
    use std::sync::OnceLock;

    use crate::id::IdGen;

    /// A new ULID, unique within the process.
    pub fn new() -> String {
        static IDS: OnceLock<IdGen> = OnceLock::new();
        IDS.get_or_init(IdGen::new).next_id().to_string()
    }

    /// Whether `s` is a canonical ULID.
    pub fn is_ulid(s: &str) -> bool {
        s.len() == 26
            && s.starts_with(|c: char| ('0'..='7').contains(&c))
            && s.bytes().all(|b| {
                b.is_ascii_digit()
                    || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
            })
    }
}

/// The link's time limits (C10 "Limits"). Fixed in the product; tests
/// shorten them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timings {
    /// Connect, proxy, TLS and upgrade (also each HTTPS request).
    pub connect: Duration,
    /// `hello_ack` after `hello`.
    pub hello_ack: Duration,
    /// Ping interval.
    pub ping: Duration,
    /// Silence before the link is dropped.
    pub silence: Duration,
    /// `status`: at most once per this.
    pub status_min: Duration,
    /// `status`: at least once per this.
    pub status_max: Duration,
    /// Backoff: the first window after start.
    pub first_window: Duration,
    /// Backoff: the window after a control plane `1001` or `503`.
    pub wide_window: Duration,
    /// Backoff: the cap.
    pub cap: Duration,
    /// Backoff: the first window (`2^0 s`).
    pub base: Duration,
    /// Retries for states that need the operator.
    pub hourly: Duration,
    /// How long a close handshake may take.
    pub close_wait: Duration,
    /// An HTTPS bulk request without progress.
    pub no_progress: Duration,
    /// Free space left on the artifact store's file system after a fetch,
    /// in bytes.
    pub free_space_min: u64,
}

impl Default for Timings {
    fn default() -> Self {
        Timings {
            connect: Duration::from_secs(10),
            hello_ack: Duration::from_secs(10),
            ping: Duration::from_secs(15),
            silence: Duration::from_secs(45),
            status_min: Duration::from_secs(5),
            status_max: Duration::from_secs(60),
            first_window: Duration::from_secs(1),
            wide_window: Duration::from_secs(30),
            cap: Duration::from_secs(60),
            base: Duration::from_secs(1),
            hourly: Duration::from_secs(3600),
            close_wait: Duration::from_secs(5),
            no_progress: Duration::from_secs(60),
            free_space_min: 1 << 30,
        }
    }
}

/// What the link reads from the rest of the daemon.
pub struct Sources {
    /// The active revision (0: none).
    pub revision: Box<dyn Fn() -> u64 + Send + Sync>,
    /// The C3 `Status` without `control_plane`, which the link adds.
    pub status: Box<dyn Fn() -> Value + Send + Sync>,
    /// The configuration manager, which activates deliveries.
    pub manager: Arc<crate::manager::ConfigManager>,
    /// The artifact store, which fetched artifacts go to.
    pub artifacts: Arc<shrike_api::artifacts::Artifacts>,
    /// Its uploads directory (`state_dir/artifacts`).
    pub artifacts_dir: PathBuf,
}

/// Everything the link thread uses.
pub(crate) struct Context {
    endpoint: Endpoint,
    token_file: PathBuf,
    store: Store,
    shared: Arc<Shared>,
    timings: Timings,
    instance: Instance,
    sources: Sources,
    /// The instance id of the active credential, once known.
    instance_id: std::sync::Mutex<Option<String>>,
    manager: Arc<crate::manager::ConfigManager>,
    artifacts: Arc<shrike_api::artifacts::Artifacts>,
    artifacts_dir: PathBuf,
    /// The active delivery (`delivery.json`).
    delivery: delivery::Held,
}

impl Context {
    fn instance_id(&self) -> Option<String> {
        self.instance_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Reads `delivery.json` for the active credential: reset when its
    /// url or instance id changed (enrolment rule 11). A delivery whose
    /// resources are not all active (a start repair left some out, #170)
    /// is reported as null, so that the control plane offers it again; the
    /// file stays until the next delivery replaces it.
    fn load_delivery(&self, instance_id: &str) {
        let state = delivery::load(&self.store, &self.endpoint.url.to_string(), instance_id)
            .filter(|s| {
                let complete = s.complete(&self.manager.delivered());
                if !complete {
                    tracing::warn!(
                        digest = s.digest.as_str(),
                        "delivered resources were left out at start; the delivery is reported as none, so that the control plane offers it again"
                    );
                }
                complete
            });
        self.delivery.set(state);
    }

    fn set_instance_id(&self, id: &str) {
        *self.instance_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.to_owned());
        self.shared.set_instance_id(Some(id.to_owned()));
    }

    /// `HelloBody`.
    fn hello_body(&self) -> Value {
        let revision = (self.sources.revision)();
        json!({
            "instance_id": self.instance_id(),
            "name": self.instance.name,
            "labels": self.instance.labels,
            "version": env!("CARGO_PKG_VERSION"),
            "commit": crate::api::COMMIT,
            "capabilities": session::CAPABILITIES,
            "revision": if revision == 0 { Value::Null } else { revision.into() },
            "delivery": self.delivery.get().map_or(Value::Null, |d| d.to_json()),
        })
    }

    /// The C3 `Status` with `control_plane`.
    fn status(&self) -> Value {
        let mut s = (self.sources.status)();
        if let Some(o) = s.as_object_mut() {
            o.insert("control_plane".into(), self.shared.to_json());
        }
        s
    }
}

/// A running link: its thread and what it shares.
#[derive(Debug)]
pub struct Link {
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Link {
    /// Decides what to do (enrol or link, C10 enrolment rule 5) and starts
    /// the link thread. Fails only when the thread cannot start: a
    /// `state_dir/control-plane` that cannot be created or set to 0700
    /// leaves the link off (`enrol_failed`, `state_dir_permissions`) and
    /// the daemon serving (C10 principle 1).
    pub fn start(
        config: &ControlPlane,
        state_dir: &Path,
        instance: &Instance,
        sources: Sources,
        timings: Timings,
    ) -> Result<Link, String> {
        let (store, file, (plan, warning)) = match Store::open(state_dir) {
            Ok(store) => {
                let file = store.load();
                let token = credential::read_token(&config.enrolment_token_file);
                let decision =
                    credential::decide(&config.url, &config.enrolment_token_file, &file, token);
                (store, file, decision)
            }
            Err(e) => (
                Store::unopened(state_dir),
                credential::CredentialFile::default(),
                (
                    Plan::Fail(
                        Code::StateDirPermissions,
                        format!("the control plane link is off: {e}"),
                    ),
                    None,
                ),
            ),
        };
        let (state, id) = match &plan {
            Plan::Connect(a) => (State::Connecting, Some(a.instance_id.clone())),
            Plan::Enrol { keep, .. } => (
                State::Enrolling,
                keep.as_ref().map(|a| a.instance_id.clone()),
            ),
            Plan::Fail(..) => (State::EnrolFailed, None),
        };
        let shared = Arc::new(Shared::new(config.url.to_string(), state, id.clone()));
        if let Some((code, message)) = warning {
            tracing::error!(
                code = code.as_str(),
                message = message.as_str(),
                "control plane link"
            );
            shared.set_error(code, message);
        }
        // Reported before the thread starts, so the state and its reason
        // are never seen apart.
        if let Plan::Fail(code, message) = &plan {
            enrol_failed(&shared, *code, message.clone());
        }
        let Sources {
            revision,
            status,
            manager,
            artifacts,
            artifacts_dir,
        } = sources;
        let sources = Sources {
            revision,
            status,
            manager: Arc::clone(&manager),
            artifacts: Arc::clone(&artifacts),
            artifacts_dir: artifacts_dir.clone(),
        };
        let known_id = id.clone();
        let ctx = Context {
            endpoint: Endpoint {
                url: config.url.clone(),
                proxy: config.proxy.clone(),
                ca_file: config.ca_file.clone(),
            },
            token_file: config.enrolment_token_file.clone(),
            store,
            shared: Arc::clone(&shared),
            timings,
            instance: instance.clone(),
            sources,
            instance_id: std::sync::Mutex::new(id),
            manager,
            artifacts,
            artifacts_dir,
            delivery: delivery::Held::new(Arc::clone(&shared)),
        };
        if let Some(id) = &known_id
            && !matches!(plan, Plan::Fail(..))
        {
            ctx.load_delivery(id);
        }
        let (stop, stop_rx) = watch::channel(false);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|e| format!("cannot start the control plane link runtime: {e}"))?;
        let thread = std::thread::Builder::new()
            .name("shriked-link".into())
            .spawn(move || rt.block_on(run(ctx, plan, file, stop_rx)))
            .map_err(|e| format!("cannot start the control plane link thread: {e}"))?;
        Ok(Link {
            shared,
            stop,
            thread: Some(thread),
        })
    }

    /// The state the admin API reads.
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Closes the link with `1001` and waits for the thread (at most about
    /// the close wait).
    pub fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// At most one log line a minute for one kind of failure, counting the
/// ones left out.
#[derive(Default)]
struct Throttle {
    last: Option<Instant>,
    quiet: u64,
}

impl Throttle {
    /// The number of lines left out since the last one, when one is due.
    fn due(&mut self) -> Option<u64> {
        if self
            .last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            self.quiet += 1;
            return None;
        }
        self.last = Some(Instant::now());
        Some(std::mem::take(&mut self.quiet))
    }
}

/// Logs "link down" at `warn` and TLS failures at `error`, each the first
/// time, then at most once a minute (C10 "Logs").
#[derive(Default)]
struct DownLog {
    down: Throttle,
    tls: Throttle,
}

impl DownLog {
    fn log(&mut self, code: &str, message: &str) {
        if let Some(quiet) = self.down.due() {
            tracing::warn!(
                code,
                message,
                not_logged_since = quiet,
                "control plane link down; retrying"
            );
        }
    }

    fn tls(&mut self, message: &str) {
        if let Some(quiet) = self.tls.due() {
            tracing::error!(
                code = "tls",
                message,
                not_logged_since = quiet,
                "control plane link"
            );
        }
    }
}

/// The states that need the operator; a transient failure does not end
/// them, only a link that comes up (or a newer such state).
fn sticky(s: State) -> bool {
    matches!(
        s,
        State::CredentialRejected | State::UnsupportedLinkVersion | State::Conflict
    )
}

/// Reports a failure: `last_error`, the state, the log.
fn report(ctx: &Context, f: &Failure, transient: State, down: &mut DownLog) {
    ctx.shared.set_error(f.code, f.message.clone());
    match f.state {
        Some(s) => {
            ctx.shared.set_state(s);
            tracing::error!(
                code = f.code.as_str(),
                message = f.message.as_str(),
                state = s.as_str(),
                "control plane link needs the operator"
            );
        }
        None => {
            let keep = f.code == Code::RateLimited || sticky(ctx.shared.state());
            if !keep {
                ctx.shared.set_state(transient);
            }
            if f.code == Code::Tls {
                down.tls(&f.message);
            } else {
                down.log(f.code.as_str(), &f.message);
            }
        }
    }
}

async fn run(
    ctx: Context,
    plan: Plan,
    file: credential::CredentialFile,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(ctx.timings.clone());
    let mut down = DownLog::default();
    if sleep_or_stop(backoff.first(), &mut stop).await {
        return;
    }
    let active = match plan {
        Plan::Connect(a) => a,
        Plan::Fail(..) => {
            let _ = stop.changed().await;
            return;
        }
        Plan::Enrol {
            token,
            secret,
            new_secret,
            keep,
        } => match enrol(
            &ctx,
            &mut backoff,
            &mut down,
            &mut stop,
            file,
            token,
            secret,
            new_secret,
            keep,
        )
        .await
        {
            Some(a) => a,
            None => return,
        },
    };
    ctx.load_delivery(&active.instance_id);
    link(&ctx, &active, &mut backoff, &mut down, &mut stop).await;
}

fn enrol_failed(shared: &Shared, code: Code, message: String) {
    tracing::error!(
        code = code.as_str(),
        message = message.as_str(),
        "control plane enrolment failed; it waits for a restart of shriked"
    );
    shared.set_error(code, message);
    shared.set_state(State::EnrolFailed);
}

/// Enrols (rules 6 and 7). Returns the credential to link with, or `None`
/// when the daemon stops or enrolment failed for good (then it waits for
/// the stop).
#[allow(clippy::too_many_arguments)]
async fn enrol(
    ctx: &Context,
    backoff: &mut Backoff,
    down: &mut DownLog,
    stop: &mut watch::Receiver<bool>,
    mut file: credential::CredentialFile,
    token: credential::Token,
    secret: String,
    new_secret: bool,
    keep: Option<Active>,
) -> Option<Active> {
    let url = &ctx.endpoint.url;
    if new_secret {
        file.pending = Some(credential::Pending {
            url: url.to_string(),
            secret: secret.clone(),
            token_sha256: token.sha256.clone(),
        });
        // The secret must be on disk before it is sent (rule 6).
        while let Err(e) = ctx.store.save(&file) {
            tracing::error!(
                error = e.as_str(),
                "cannot record the pending enrolment; retrying"
            );
            if sleep_or_stop(backoff.next(Wait::Backoff), stop).await {
                return None;
            }
        }
    }
    let body = json!({
        "secret": secret,
        "name": ctx.instance.name,
        "labels": ctx.instance.labels,
        "version": env!("CARGO_PKG_VERSION"),
        "commit": crate::api::COMMIT,
    })
    .to_string()
    .into_bytes();
    loop {
        let attempt = async {
            let tls = transport::open(&ctx.endpoint, ctx.timings.connect).await?;
            let answer =
                transport::post_enrol(tls, url, &token.value, body.clone(), ctx.timings.connect)
                    .await?;
            enrol_answer(url, &ctx.token_file, answer)
        };
        let result = tokio::select! {
            r = attempt => r,
            _ = stop.changed() => return None,
        };
        let failure = match result {
            Ok(id) => {
                let enrolled = credential::enrolled(url, &id, &secret, &token.sha256);
                while let Err(e) = ctx.store.save(&enrolled) {
                    tracing::error!(error = e.as_str(), "cannot record the credential; retrying");
                    if sleep_or_stop(backoff.next(Wait::Backoff), stop).await {
                        return None;
                    }
                }
                ctx.set_instance_id(&id);
                ctx.shared.set_state(State::Connecting);
                tracing::info!(url = %url, instance_id = id.as_str(), "enrolled with the control plane");
                return enrolled.active();
            }
            Err(f) => f,
        };
        if failure.state == Some(State::EnrolFailed) {
            match keep {
                // Rule 7: an active credential keeps its link, the
                // rejection in last_error.
                Some(a) => {
                    tracing::error!(
                        code = failure.code.as_str(),
                        message = failure.message.as_str(),
                        "control plane enrolment rejected; linking with the existing credential"
                    );
                    ctx.shared.set_error(failure.code, failure.message);
                    ctx.shared.set_state(State::Connecting);
                    return Some(a);
                }
                None => {
                    enrol_failed(&ctx.shared, failure.code, failure.message);
                    let _ = stop.changed().await;
                    return None;
                }
            }
        }
        report(ctx, &failure, State::Enrolling, down);
        if sleep_or_stop(backoff.next(failure.wait), stop).await {
            return None;
        }
    }
}

/// The instance id from a `201`, or the failure an answer means (rule 7).
fn enrol_answer(
    url: &crate::config::CpUrl,
    token_file: &Path,
    a: transport::Answer,
) -> Result<String, Failure> {
    let detail = transport::problem_detail(&a.body);
    let said = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    let at = format!("POST {url}/v1/enrol");
    let rejected = |code, message| Failure {
        code,
        message,
        wait: Wait::Hourly,
        state: Some(State::EnrolFailed),
    };
    match a.status {
        201 => {
            let id = serde_json::from_slice::<Value>(&a.body)
                .ok()
                .and_then(|v| {
                    v.get("instance_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .filter(|id| ids::is_ulid(id));
            id.ok_or_else(|| {
                Failure::transient(
                    Code::Protocol,
                    format!(
                        "{at} answered 201 without an instance_id; retried with the same secret"
                    ),
                )
            })
        }
        401 => {
            let reason = serde_json::from_slice::<Value>(&a.body)
                .ok()
                .and_then(|v| v.get("reason").and_then(Value::as_str).map(str::to_owned));
            let (code, what) = match reason.as_deref() {
                Some("expired") => (Code::TokenExpired, "has expired"),
                Some("used") => (Code::TokenUsed, "has no uses left"),
                Some("secret_mismatch") => (
                    Code::SecretMismatch,
                    "was used with another secret (the state directory was reset during enrolment, or another instance of this name spent it)",
                ),
                _ => (Code::TokenInvalid, "is unknown, revoked or malformed"),
            };
            Err(rejected(
                code,
                format!(
                    "the control plane {url} rejected the enrolment token: it {what}{said}; create a new token on the control plane, write it to {} and restart shriked",
                    token_file.display()
                ),
            ))
        }
        400 | 415 => Err(rejected(
            Code::Protocol,
            format!("{at} answered {}{said}; report a bug", a.status),
        )),
        429 => Err(Failure {
            code: Code::RateLimited,
            message: format!(
                "{at} answered 429{said}: too many failed enrolments from this address; retried after Retry-After"
            ),
            wait: Wait::RetryAfter(a.retry_after.unwrap_or(Duration::ZERO)),
            state: None,
        }),
        500..=599 => Err(Failure {
            code: Code::ControlPlaneError,
            message: format!("{at} answered {}{said}; retried", a.status),
            wait: a.retry_after.map_or(Wait::Backoff, Wait::RetryAfter),
            state: None,
        }),
        300..=399 => Err(Failure::transient(
            Code::Protocol,
            format!(
                "{at} answered {}, a redirect, which the daemon never follows: set control_plane.url to the control plane's own address",
                a.status
            ),
        )),
        s => Err(Failure::transient(
            Code::Protocol,
            format!("{at} answered {s}{said}"),
        )),
    }
}

/// The reaction to the end of a link (C10 close code table).
fn reaction(end: &End) -> (Option<(Code, String)>, Wait, Option<State>, &'static str) {
    let reason = if end.reason.is_empty() {
        String::new()
    } else {
        format!(" ({})", end.reason)
    };
    if !end.by_peer {
        // We closed (protocol error, message too big) or it dropped.
        let wait = Wait::Backoff;
        let result = match end.error.as_ref().map(|e| e.0) {
            Some(c) => c.result(),
            None => "network",
        };
        return (end.error.clone(), wait, None, result);
    }
    match end.code {
        close::REJECTED => (
            Some((
                Code::CredentialRejected,
                format!(
                    "the control plane closed the link with 4001{reason}: the credential was rejected or revoked; enrol this instance again with a token for it; retried hourly"
                ),
            )),
            Wait::Hourly,
            Some(State::CredentialRejected),
            "rejected",
        ),
        close::CONFLICT => (
            Some((
                Code::Conflict,
                format!(
                    "the control plane closed the link with 4009{reason}: another host uses this instance's credential (a copied state directory); enrol the copy as a new instance and clear the conflict on the control plane; retried hourly"
                ),
            )),
            Wait::Hourly,
            Some(State::Conflict),
            "rejected",
        ),
        close::PROTOCOL => (
            Some((
                Code::Protocol,
                format!(
                    "the control plane closed the link with 4003{reason}: a protocol error; report a bug"
                ),
            )),
            Wait::Backoff,
            None,
            "protocol",
        ),
        close::TOO_BIG => (
            Some((
                Code::Protocol,
                format!(
                    "the control plane closed the link with 1009{reason}: a message over its limit; report a bug"
                ),
            )),
            Wait::Backoff,
            None,
            "protocol",
        ),
        close::GOING_AWAY => (
            None,
            Wait::Wide(Duration::ZERO),
            None,
            "control_plane_error",
        ),
        // A 4002 before hello_ack lost a race with a newer link of this
        // instance: credential and transport worked (C8: `ok`).
        close::SUPERSEDED => (None, Wait::Backoff, None, "ok"),
        // 1000 and unknown codes: the usual backoff.
        _ => (None, Wait::Backoff, None, "network"),
    }
}

/// Links, and relinks, until the daemon stops (C10 "Reconnect").
async fn link(
    ctx: &Context,
    active: &Active,
    backoff: &mut Backoff,
    down: &mut DownLog,
    stop: &mut watch::Receiver<bool>,
) {
    let bearer = active.bearer();
    let url = &ctx.endpoint.url;
    loop {
        if !sticky(ctx.shared.state()) {
            ctx.shared.set_state(State::Connecting);
        }
        let attempt = async {
            let tls = transport::open(&ctx.endpoint, ctx.timings.connect).await?;
            transport::upgrade(tls, url, &bearer, ctx.timings.connect).await
        };
        let ws = tokio::select! {
            r = attempt => r,
            _ = stop.changed() => return,
        };
        let wait = match ws {
            Err(f) => {
                ctx.shared.count(f.code.result());
                report(ctx, &f, State::Connecting, down);
                f.wait
            }
            Ok(ws) => {
                let end = session::run(ws, ctx, &bearer, stop.clone()).await;
                if end.shutdown {
                    return;
                }
                backoff.link_lasted(end.up_for);
                let (error, wait, state, result) = reaction(&end);
                if !end.was_up {
                    ctx.shared.count(result);
                }
                match end.code {
                    close::SUPERSEDED if end.by_peer => tracing::warn!(
                        reason = end.reason.as_str(),
                        "control plane link superseded by a newer link of this instance (4002)"
                    ),
                    close::PROTOCOL | close::TOO_BIG => tracing::error!(
                        code = end.code,
                        by_peer = end.by_peer,
                        reason = end.reason.as_str(),
                        "control plane link closed: protocol error"
                    ),
                    _ => {}
                }
                let failure = Failure {
                    code: error.as_ref().map_or(Code::Network, |e| e.0),
                    message: error
                        .as_ref()
                        .map(|e| e.1.clone())
                        .unwrap_or_else(|| format!("closed with {} {}", end.code, end.reason)),
                    wait,
                    state,
                };
                if error.is_some() {
                    report(ctx, &failure, State::Connecting, down);
                } else {
                    if !sticky(ctx.shared.state()) {
                        ctx.shared.set_state(State::Connecting);
                    }
                    down.log(&end.code.to_string(), &failure.message);
                }
                wait
            }
        };
        if sleep_or_stop(backoff.next(wait), stop).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(code: u16, by_peer: bool, was_up: bool) -> End {
        End {
            was_up,
            up_for: Duration::ZERO,
            code,
            by_peer,
            reason: "why".into(),
            error: None,
            shutdown: false,
        }
    }

    #[test]
    fn close_code_reactions() {
        let r = reaction(&end(4001, true, true));
        assert_eq!((r.1, r.2), (Wait::Hourly, Some(State::CredentialRejected)));
        assert_eq!(r.0.unwrap().0, Code::CredentialRejected);
        let r = reaction(&end(4009, true, true));
        assert_eq!((r.1, r.2), (Wait::Hourly, Some(State::Conflict)));
        let r = reaction(&end(4003, true, true));
        assert_eq!((r.0.unwrap().0, r.1), (Code::Protocol, Wait::Backoff));
        let r = reaction(&end(1009, true, true));
        assert_eq!(r.0.unwrap().0, Code::Protocol);
        let r = reaction(&end(1001, true, true));
        assert_eq!((r.0, r.1), (None, Wait::Wide(Duration::ZERO)));
        for code in [1000, 4002, 4999, 3000] {
            let r = reaction(&end(code, true, true));
            assert_eq!((r.0, r.1, r.2), (None, Wait::Backoff, None), "{code}");
        }
        let mut dropped = end(1006, false, true);
        dropped.error = Some((Code::Network, "silent".into()));
        let r = reaction(&dropped);
        assert_eq!(
            (r.0.unwrap().0, r.1, r.3),
            (Code::Network, Wait::Backoff, "network")
        );
    }

    fn answer(status: u16, body: &str, retry: Option<u64>) -> transport::Answer {
        transport::Answer {
            status,
            retry_after: retry.map(Duration::from_secs),
            body: bytes::Bytes::from(body.to_owned()),
        }
    }

    #[test]
    fn enrol_answers() {
        let url = crate::config::CpUrl::parse("https://cp.example").unwrap();
        let tf = Path::new("/etc/shrike/enrolment-token");
        let id = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";
        assert_eq!(
            enrol_answer(
                &url,
                tf,
                answer(201, &format!(r#"{{"instance_id":"{id}"}}"#), None)
            )
            .unwrap(),
            id
        );
        let f = enrol_answer(&url, tf, answer(201, "{}", None)).unwrap_err();
        assert_eq!((f.code, f.state), (Code::Protocol, None));
        for (reason, code) in [
            ("expired", Code::TokenExpired),
            ("used", Code::TokenUsed),
            ("secret_mismatch", Code::SecretMismatch),
            ("invalid", Code::TokenInvalid),
            ("later", Code::TokenInvalid),
        ] {
            let body = format!(
                r#"{{"type":"urn:shrike:problem:enrolment-rejected","status":401,"detail":"d\u001b","reason":"{reason}"}}"#
            );
            let f = enrol_answer(&url, tf, answer(401, &body, None)).unwrap_err();
            assert_eq!(
                (f.code, f.state),
                (code, Some(State::EnrolFailed)),
                "{reason}"
            );
            assert!(
                f.message.contains(": d?;") && f.message.contains("/etc/shrike/enrolment-token"),
                "{}",
                f.message
            );
        }
        let f = enrol_answer(&url, tf, answer(400, "{}", None)).unwrap_err();
        assert_eq!(
            (f.code, f.state),
            (Code::Protocol, Some(State::EnrolFailed))
        );
        let f = enrol_answer(&url, tf, answer(429, "{}", Some(7))).unwrap_err();
        assert_eq!(
            (f.code, f.wait, f.state),
            (
                Code::RateLimited,
                Wait::RetryAfter(Duration::from_secs(7)),
                None
            )
        );
        for s in [500, 502, 503, 504] {
            let f = enrol_answer(&url, tf, answer(s, "", None)).unwrap_err();
            assert_eq!(
                (f.code, f.wait, f.state),
                (Code::ControlPlaneError, Wait::Backoff, None)
            );
        }
        let f = enrol_answer(&url, tf, answer(503, "", Some(20))).unwrap_err();
        assert_eq!(f.wait, Wait::RetryAfter(Duration::from_secs(20)));
        let f = enrol_answer(&url, tf, answer(302, "", None)).unwrap_err();
        assert_eq!((f.code, f.state), (Code::Protocol, None));
    }

    #[test]
    fn throttle_logs_once_a_minute() {
        let mut t = Throttle::default();
        assert_eq!(t.due(), Some(0));
        assert_eq!(t.due(), None);
        assert_eq!(t.due(), None);
        t.last = Some(Instant::now() - Duration::from_secs(61));
        assert_eq!(t.due(), Some(2));
        assert_eq!(t.due(), None);
    }

    #[test]
    fn ids_are_ulids() {
        let a = ids::new();
        assert!(ids::is_ulid(&a), "{a}");
        assert_ne!(a, ids::new());
    }
}
