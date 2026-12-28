//! What the link reports: `Status.control_plane` (C3), the C8 metrics and
//! the peer text rule of C10 ("Close reasons and `error.message` are the
//! peer's free text: logged truncated, control characters replaced").

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use serde_json::{Value, json};
use shrike_api::metrics::{Encoder, Type};

use crate::log;

/// Bytes of peer text kept in a log line or `last_error` (C10 "Limits":
/// `error.message`, detail, `last_error`).
pub const PEER_TEXT: usize = 512;
/// Bytes of a close reason kept (C10 "Limits", RFC 6455).
pub const CLOSE_REASON: usize = 123;

/// `Status.control_plane.state` (C10 "`Status.control_plane`").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Enrolling (transient).
    Enrolling,
    /// Connecting or waiting to reconnect (transient).
    Connecting,
    /// The link is up (after `hello_ack`).
    Connected,
    /// Enrolment was rejected; waits for a restart.
    EnrolFailed,
    /// `401` or `4001`; retried hourly.
    CredentialRejected,
    /// `426`; retried hourly.
    UnsupportedLinkVersion,
    /// `4009`; retried hourly.
    Conflict,
}

impl State {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Enrolling => "enrolling",
            State::Connecting => "connecting",
            State::Connected => "connected",
            State::EnrolFailed => "enrol_failed",
            State::CredentialRejected => "credential_rejected",
            State::UnsupportedLinkVersion => "unsupported_link_version",
            State::Conflict => "conflict",
        }
    }
}

/// `last_error.code` (C10, open enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// No credential and no token file.
    TokenFileMissing,
    /// Token file readable by others, or unreadable.
    TokenFilePermissions,
    /// `state_dir/control-plane` cannot be created or set to 0700.
    StateDirPermissions,
    /// `enrolment-rejected` `invalid` (also a token the daemon cannot send).
    TokenInvalid,
    /// `enrolment-rejected` `expired`.
    TokenExpired,
    /// `enrolment-rejected` `used`.
    TokenUsed,
    /// `enrolment-rejected` `secret_mismatch`.
    SecretMismatch,
    /// `429`.
    RateLimited,
    /// `5xx`.
    ControlPlaneError,
    /// `connect()` refused locally with `EPERM` or `EACCES`.
    EgressBlocked,
    /// Resolve, connect or read failed.
    Network,
    /// Certificate or handshake failure.
    Tls,
    /// The proxy refused or failed `CONNECT`.
    Proxy,
    /// `401` or `4001` on the credential.
    CredentialRejected,
    /// `426`.
    UnsupportedLinkVersion,
    /// `4009`.
    Conflict,
    /// 3xx, bad message, `4003`, `400` on the upgrade.
    Protocol,
}

impl Code {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::TokenFileMissing => "token_file_missing",
            Code::TokenFilePermissions => "token_file_permissions",
            Code::StateDirPermissions => "state_dir_permissions",
            Code::TokenInvalid => "token_invalid",
            Code::TokenExpired => "token_expired",
            Code::TokenUsed => "token_used",
            Code::SecretMismatch => "secret_mismatch",
            Code::RateLimited => "rate_limited",
            Code::ControlPlaneError => "control_plane_error",
            Code::EgressBlocked => "egress_blocked",
            Code::Network => "network",
            Code::Tls => "tls",
            Code::Proxy => "proxy",
            Code::CredentialRejected => "credential_rejected",
            Code::UnsupportedLinkVersion => "unsupported_link_version",
            Code::Conflict => "conflict",
            Code::Protocol => "protocol",
        }
    }

    /// The `result` label of `shrike_control_plane_connects_total` (C8)
    /// for a failed attempt with this code.
    pub fn result(self) -> &'static str {
        match self {
            Code::Network => "network",
            Code::EgressBlocked => "egress_blocked",
            Code::Tls => "tls",
            Code::Proxy => "proxy",
            Code::UnsupportedLinkVersion => "unsupported_link_version",
            Code::ControlPlaneError => "control_plane_error",
            Code::RateLimited => "rate_limited",
            Code::Protocol => "protocol",
            Code::TokenFileMissing
            | Code::TokenFilePermissions
            | Code::StateDirPermissions
            | Code::TokenInvalid
            | Code::TokenExpired
            | Code::TokenUsed
            | Code::SecretMismatch
            | Code::CredentialRejected
            | Code::Conflict => "rejected",
        }
    }
}

/// The `result` values of `shrike_control_plane_connects_total`, all
/// exposed from the start so that rates work.
pub const RESULTS: [&str; 10] = [
    "ok",
    "network",
    "egress_blocked",
    "tls",
    "proxy",
    "rejected",
    "unsupported_link_version",
    "control_plane_error",
    "rate_limited",
    "protocol",
];

/// The `outcome` values of `shrike_control_plane_deliveries_total`
/// (`config_result` outcomes), all exposed from the start.
pub const OUTCOMES: [&str; 5] = ["activated", "unchanged", "rejected", "failed", "superseded"];

/// `last_error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastError {
    /// When.
    pub time: SystemTime,
    /// What.
    pub code: Code,
    /// What failed, where and what to do; peer text in it is already cut.
    pub message: String,
}

#[derive(Debug)]
struct Inner {
    state: State,
    last_error: Option<LastError>,
    instance_id: Option<String>,
    last_contact: Option<SystemTime>,
    connected: bool,
    /// `Status.control_plane.delivery` (C10 `Delivery`), or null.
    delivery: Value,
}

/// The link's state, shared between the link thread (writer) and the
/// admin API (reader). One short mutex; never touched by the request path.
#[derive(Debug)]
pub struct Shared {
    url: String,
    inner: Mutex<Inner>,
    connects: [AtomicU64; RESULTS.len()],
    deliveries: [AtomicU64; OUTCOMES.len()],
    /// Bumped on every change a `status` message should carry.
    version: AtomicU64,
}

impl Shared {
    /// The state at start.
    pub fn new(url: String, state: State, instance_id: Option<String>) -> Self {
        Shared {
            url,
            inner: Mutex::new(Inner {
                state,
                last_error: None,
                instance_id,
                last_contact: None,
                connected: false,
                delivery: Value::Null,
            }),
            connects: Default::default(),
            deliveries: Default::default(),
            version: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The current state.
    pub fn state(&self) -> State {
        self.lock().state
    }

    /// The last error, if any.
    pub fn last_error(&self) -> Option<LastError> {
        self.lock().last_error.clone()
    }

    /// Sets the state.
    pub fn set_state(&self, state: State) {
        let mut g = self.lock();
        if g.state != state {
            g.state = state;
            g.connected = state == State::Connected;
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records an error (it stays until a newer one).
    pub fn set_error(&self, code: Code, message: String) {
        self.lock().last_error = Some(LastError {
            time: SystemTime::now(),
            code,
            message,
        });
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// The instance id of the active credential.
    pub fn set_instance_id(&self, id: Option<String>) {
        let mut g = self.lock();
        if g.instance_id != id {
            g.instance_id = id;
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A frame came from the control plane. Not a change for `status`.
    pub fn contact(&self) {
        self.lock().last_contact = Some(SystemTime::now());
    }

    /// Counts a connection attempt.
    pub fn count(&self, result: &str) {
        if let Some(i) = RESULTS.iter().position(|r| *r == result) {
            self.connects[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The active delivery (`Delivery`, or null).
    pub fn delivery(&self) -> Value {
        self.lock().delivery.clone()
    }

    /// Sets the active delivery.
    pub fn set_delivery(&self, delivery: Value) {
        let mut g = self.lock();
        if g.delivery != delivery {
            g.delivery = delivery;
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts an answered offer by outcome.
    pub fn count_delivery(&self, outcome: &str) {
        if let Some(i) = OUTCOMES.iter().position(|o| *o == outcome) {
            self.deliveries[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Offers answered with `outcome`.
    pub fn deliveries(&self, outcome: &str) -> u64 {
        OUTCOMES
            .iter()
            .position(|o| *o == outcome)
            .map_or(0, |i| self.deliveries[i].load(Ordering::Relaxed))
    }

    /// Attempts counted with `result`.
    pub fn connects(&self, result: &str) -> u64 {
        RESULTS
            .iter()
            .position(|r| *r == result)
            .map_or(0, |i| self.connects[i].load(Ordering::Relaxed))
    }

    /// Changes so far, for "status on change".
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    /// `Status.control_plane` (C3).
    pub fn to_json(&self) -> Value {
        let g = self.lock();
        let last_error = g.last_error.as_ref().map(|e| {
            json!({
                "time": log::format_time(e.time),
                "code": e.code.as_str(),
                "message": e.message,
            })
        });
        json!({
            "state": g.state.as_str(),
            "last_error": last_error,
            "url": self.url,
            "instance_id": g.instance_id,
            "last_contact_at": g.last_contact.map(log::format_time),
            "delivery": g.delivery,
            "events_pending": 0,
        })
    }

    /// The C8 metrics of the link.
    pub fn metrics(&self, enc: &mut Encoder) {
        let (connected, contact) = {
            let g = self.lock();
            (g.connected, g.last_contact)
        };
        enc.family(
            "shrike_control_plane_connected",
            "1 while the link to the control plane is up (after hello_ack).",
            Type::Gauge,
        );
        enc.sample(
            "shrike_control_plane_connected",
            &[],
            if connected { 1.0 } else { 0.0 },
        );
        enc.family(
            "shrike_control_plane_connects_total",
            "Connection attempts to the control plane, by result.",
            Type::Counter,
        );
        for (i, r) in RESULTS.iter().enumerate() {
            enc.sample(
                "shrike_control_plane_connects_total",
                &[("result", r)],
                self.connects[i].load(Ordering::Relaxed) as f64,
            );
        }
        enc.family(
            "shrike_control_plane_last_contact_timestamp_seconds",
            "Unix time of the last frame received from the control plane; 0 before the first.",
            Type::Gauge,
        );
        let secs = contact
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0.0, |d| d.as_secs_f64());
        enc.sample(
            "shrike_control_plane_last_contact_timestamp_seconds",
            &[],
            secs,
        );
        enc.family(
            "shrike_control_plane_deliveries_total",
            "Configuration offers answered, by config_result outcome.",
            Type::Counter,
        );
        for (i, o) in OUTCOMES.iter().enumerate() {
            enc.sample(
                "shrike_control_plane_deliveries_total",
                &[("outcome", o)],
                self.deliveries[i].load(Ordering::Relaxed) as f64,
            );
        }
    }
}

/// Peer text made safe to log or show: control and format characters
/// (bidi overrides, zero-width characters) become `?`, and text over `max`
/// bytes is cut on a character boundary and ends with `...`. The same rule
/// as the control plane's `peertext.Clip`.
pub fn peer_text(s: &str, max: usize) -> String {
    let replaced = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
                | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffd}')
    };
    let mut out = String::with_capacity(s.len().min(max));
    let limit = if s.len() > max {
        max.saturating_sub(3)
    } else {
        max
    };
    let mut cut = false;
    for c in s.chars() {
        let c = if replaced(c) { '?' } else { c };
        if out.len() + c.len_utf8() > limit {
            cut = true;
            break;
        }
        out.push(c);
    }
    if cut {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_text_replaces_and_cuts() {
        assert_eq!(peer_text("0.6.0", 512), "0.6.0");
        assert_eq!(peer_text("a\u{1b}b\nc\u{7f}", 512), "a?b?c?");
        assert_eq!(peer_text("a\u{202e}cba\u{2066}x\u{2069}", 512), "a?cba?x?");
        assert_eq!(peer_text("a\u{200b}b\u{feff}c\u{ad}", 512), "a?b?c?");
        assert_eq!(peer_text(&"x".repeat(600), 512).len(), 512);
        assert!(peer_text(&"x".repeat(600), 512).ends_with("..."));
        // Cut on a character boundary.
        let s = peer_text(&"\u{e9}".repeat(100), 123);
        assert!(s.len() <= 123 && s.ends_with("..."), "{s}");
        assert_eq!(peer_text(&"x".repeat(123), 123), "x".repeat(123));
    }

    #[test]
    fn status_json_has_every_key() {
        let s = Shared::new("https://cp.example".into(), State::Enrolling, None);
        let v = s.to_json();
        for k in [
            "state",
            "last_error",
            "url",
            "instance_id",
            "last_contact_at",
            "delivery",
            "events_pending",
        ] {
            assert!(v.get(k).is_some(), "{k}: {v}");
        }
        assert_eq!(v["state"], "enrolling");
        assert!(v["last_error"].is_null());
        let before = s.version();
        s.set_error(Code::Tls, "untrusted".into());
        assert!(s.version() > before);
        let v = s.to_json();
        assert_eq!(v["last_error"]["code"], "tls");
        s.contact();
        assert!(s.to_json()["last_contact_at"].is_string());
        s.count("ok");
        s.count("nonsense");
        assert_eq!(s.connects("ok"), 1);
        for c in [
            Code::TokenFileMissing,
            Code::CredentialRejected,
            Code::Conflict,
        ] {
            assert_eq!(c.result(), "rejected");
        }
    }
}
