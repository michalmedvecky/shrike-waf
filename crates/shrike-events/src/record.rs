//! The event record: the C3 `Event` object (contract C7 "The record").
//!
//! Byte strings that the protocol carries as opaque bytes (method, target,
//! header names and values, the body prefix, evidence) are kept as bytes
//! here and written as text when they are valid UTF-8, otherwise as their
//! `_base64` twin (conventions "Binary data").
//!
//! `Debug` never prints request bytes (spec 6.9), even redacted ones.

use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;
use std::ops::Range;

use serde::{Deserialize, Serialize};
use shrike_core::base64;
use shrike_core::{
    Action, BodyState, FailureReason, FieldRef, Mode, Reason, Score, TransactionId, Verdict,
};

use crate::time;

/// An operator's classification of an event (C3 `Label`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    /// Not labelled.
    #[default]
    None,
    /// A legitimate request (a false positive when it was flagged).
    Legit,
    /// An attack.
    Attack,
}

impl Label {
    /// The name used in the API and the store.
    pub const fn as_str(self) -> &'static str {
        match self {
            Label::None => "none",
            Label::Legit => "legit",
            Label::Attack => "attack",
        }
    }

    /// The label named `s`.
    pub fn parse(s: &str) -> Option<Label> {
        match s {
            "none" => Some(Label::None),
            "legit" => Some(Label::Legit),
            "attack" => Some(Label::Attack),
            _ => None,
        }
    }
}

/// One request header as stored (C3 `Header`).
#[derive(Clone, PartialEq, Eq)]
pub struct EventHeader {
    /// The name as received.
    pub name: Vec<u8>,
    /// The value as received, or `None` when it was redacted.
    pub value: Option<Vec<u8>>,
    /// The original length of a redacted value.
    pub redacted_bytes: Option<usize>,
}

/// The body as captured (C3 `Body`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct EventBody {
    /// How much of the body the daemon had.
    pub state: BodyState,
    /// The full body size, when known.
    pub size_bytes: Option<u64>,
    /// The redacted body prefix, cut to `events.capture_body_bytes`; empty
    /// when the body was withheld.
    pub prefix: Vec<u8>,
}

/// The evidence window of a finding (C7 "Evidence").
#[derive(Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Where the window starts in the field's decoded value.
    pub offset: usize,
    /// At most 256 bytes of the decoded value.
    pub bytes: Vec<u8>,
}

/// A finding as stored: the core finding and, when the field is not
/// readable in the record, its evidence.
#[derive(Clone, PartialEq)]
pub struct EventFinding {
    /// The field.
    pub field: FieldRef,
    /// The attack class.
    pub class: String,
    /// The engine's confidence for this field.
    pub score: Score,
    /// The triggering range in the field's decoded value.
    pub range: Range<usize>,
    /// The evidence window, if any.
    pub evidence: Option<Evidence>,
}

/// One engine's decision as stored (C3 `Decision`).
#[derive(Clone, PartialEq)]
pub struct EventDecision {
    /// The engine's opinion.
    pub verdict: Verdict,
    /// The engine's confidence.
    pub score: Score,
    /// The reason code.
    pub reason: Reason,
    /// The engine's message (never request data, C1).
    pub message: String,
    /// The findings.
    pub findings: Vec<EventFinding>,
    /// The tags.
    pub tags: Vec<String>,
}

/// What one engine entry did in one phase (C3 `EngineDecision`).
#[derive(Clone, PartialEq)]
pub struct EngineDecision {
    /// The engine config's name.
    pub config: String,
    /// The engine kind.
    pub engine: String,
    /// The entry's mode.
    pub mode: Mode,
    /// The phase, `request_headers` or `request_body`.
    pub phase: String,
    /// How long the call took, in milliseconds.
    pub duration_ms: f64,
    /// The decision, when the engine produced one.
    pub decision: Option<EventDecision>,
    /// Why there is no decision, when there is none.
    pub failure_reason: Option<FailureReason>,
}

/// One event (C3 `Event`), redacted.
#[derive(Clone, PartialEq)]
pub struct Event {
    /// The transaction id.
    pub id: TransactionId,
    /// When the daemon received the request headers, milliseconds since the
    /// epoch.
    pub time_ms: i64,
    /// The resolved Site.
    pub site: String,
    /// The client address, if any.
    pub client: Option<SocketAddr>,
    /// The socket peer, if any.
    pub peer: Option<SocketAddr>,
    /// The method as received.
    pub method: Vec<u8>,
    /// The target as received, redacted.
    pub target: Vec<u8>,
    /// Every header in received order, redacted.
    pub headers: Vec<EventHeader>,
    /// The body.
    pub body: EventBody,
    /// The engines' decisions, in run order.
    pub decisions: Vec<EngineDecision>,
    /// The final action.
    pub action: Action,
    /// The status sent with a block.
    pub status: Option<u16>,
    /// The config whose enforced verdict ended the pipeline.
    pub enforced_by: Option<String>,
    /// Why the fail mode applied.
    pub failure_reason: Option<FailureReason>,
    /// Receipt of the headers to the verdict, in milliseconds.
    pub duration_ms: f64,
    /// The configuration revision.
    pub revision: u64,
    /// The flags (`partial_parse`, `would_block`, `sampled`,
    /// `body_withheld`).
    pub flags: Vec<String>,
    /// The label.
    pub label: Label,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Event")
            .field("id", &self.id)
            .field("site", &self.site)
            .field("action", &self.action)
            .field("headers", &self.headers.len())
            .field("body_prefix", &self.body.prefix.len())
            .field("flags", &self.flags)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for EventHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventHeader(<{} bytes>)", self.name.len())
    }
}

/// The milliseconds since the epoch in a ULID's time part.
pub fn id_time_ms(id: TransactionId) -> i64 {
    let b = id.to_bytes();
    b[..6].iter().fold(0i64, |a, &c| (a << 8) | i64::from(c))
}

// --- JSON -------------------------------------------------------------------

/// Text when valid UTF-8, else base64: `(text, base64)`.
fn split(bytes: &[u8]) -> (Option<Cow<'_, str>>, Option<String>) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (Some(Cow::Borrowed(s)), None),
        Err(_) => (None, Some(base64::encode(bytes))),
    }
}

/// Joins a text/base64 pair back into bytes; exactly one must be present.
fn join(text: Option<Cow<'_, str>>, b64: Option<String>, what: &str) -> Result<Vec<u8>, String> {
    match (text, b64) {
        (Some(t), None) => Ok(t.into_owned().into_bytes()),
        (None, Some(b)) => base64::decode(&b).ok_or_else(|| format!("{what}_base64 is not base64")),
        _ => Err(format!("exactly one of {what} and {what}_base64")),
    }
}

#[derive(Serialize, Deserialize)]
struct SockWire {
    address: String,
    port: u16,
}

fn sock(a: Option<SocketAddr>) -> Option<SockWire> {
    a.map(|a| SockWire {
        address: a.ip().to_string(),
        port: a.port(),
    })
}

fn unsock(w: Option<SockWire>) -> Result<Option<SocketAddr>, String> {
    w.map(|w| {
        w.address
            .parse()
            .map(|ip| SocketAddr::new(ip, w.port))
            .map_err(|_| "bad address".to_string())
    })
    .transpose()
}

#[derive(Serialize, Deserialize)]
struct HeaderWire<'a> {
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    name: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_base64: Option<String>,
    // `value` is written as a string, or as null when redacted; absent when
    // `value_base64` carries it.
    #[serde(
        default,
        skip_serializing_if = "skip_value",
        deserialize_with = "present"
    )]
    value: Option<Option<Cow<'a, str>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redacted_bytes: Option<usize>,
}

/// A present `value` (null included) is `Some`; an absent one `None`.
#[allow(clippy::option_option)]
fn present<'de, 'a, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Cow<'a, str>>>, D::Error> {
    Option::<String>::deserialize(d).map(|v| Some(v.map(Cow::Owned)))
}

#[allow(clippy::ref_option, clippy::option_option)]
fn skip_value(v: &Option<Option<Cow<'_, str>>>) -> bool {
    v.is_none()
}

#[derive(Serialize, Deserialize)]
struct BodyWire {
    state: BodyState,
    size_bytes: Option<u64>,
    prefix_base64: String,
}

#[derive(Serialize, Deserialize)]
struct RangeWire {
    start: usize,
    end: usize,
}

#[derive(Serialize, Deserialize)]
struct FindingWire {
    field: FieldRef,
    class: String,
    score: Score,
    range: RangeWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_offset: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct DecisionWire {
    verdict: Verdict,
    score: Score,
    reason: Reason,
    message: String,
    findings: Vec<FindingWire>,
    tags: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct EngineDecisionWire {
    config: String,
    engine: String,
    mode: Mode,
    phase: String,
    duration_ms: f64,
    decision: Option<DecisionWire>,
    failure_reason: Option<FailureReason>,
}

#[derive(Serialize, Deserialize)]
struct EventWire<'a> {
    id: TransactionId,
    time: String,
    site: String,
    client: Option<SockWire>,
    peer: Option<SockWire>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    method: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method_base64: Option<String>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    target: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_base64: Option<String>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    headers: Option<Vec<HeaderWire<'a>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<BodyWire>,
    decisions: Vec<EngineDecisionWire>,
    action: Action,
    status: Option<u16>,
    enforced_by: Option<String>,
    failure_reason: Option<FailureReason>,
    duration_ms: f64,
    revision: u64,
    flags: Vec<String>,
    label: Label,
}

impl Event {
    fn wire(&self, full: bool) -> EventWire<'_> {
        let (method, method_base64) = split(&self.method);
        let (target, target_base64) = split(&self.target);
        let headers = full.then(|| {
            self.headers
                .iter()
                .map(|h| {
                    let (name, name_base64) = split(&h.name);
                    let (value, value_base64) = match &h.value {
                        Some(v) => {
                            let (t, b) = split(v);
                            (t.map(Some), b)
                        }
                        None => (Some(None), None),
                    };
                    HeaderWire {
                        name,
                        name_base64,
                        value,
                        value_base64,
                        redacted_bytes: h.redacted_bytes,
                    }
                })
                .collect()
        });
        let body = full.then(|| BodyWire {
            state: self.body.state,
            size_bytes: self.body.size_bytes,
            prefix_base64: base64::encode(&self.body.prefix),
        });
        EventWire {
            id: self.id,
            time: time::format_ms(self.time_ms),
            site: self.site.clone(),
            client: sock(self.client),
            peer: sock(self.peer),
            method,
            method_base64,
            target,
            target_base64,
            headers,
            body,
            decisions: self.decisions.iter().map(decision_wire).collect(),
            action: self.action,
            status: self.status,
            enforced_by: self.enforced_by.clone(),
            failure_reason: self.failure_reason,
            duration_ms: self.duration_ms,
            revision: self.revision,
            flags: self.flags.clone(),
            label: self.label,
        }
    }

    /// The event as `GET /v1/events/{id}` returns it and the export writes
    /// it: one compact JSON object.
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.wire(true)).expect("an event always serializes")
    }

    /// The event as `GET /v1/events` lists it (C3 `EventListItem`): without
    /// headers and body.
    pub fn to_list_item_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.wire(false)).expect("an event always serializes")
    }

    /// Reads an event written by [`to_json`](Self::to_json).
    pub fn from_json(bytes: &[u8]) -> Result<Event, String> {
        let w: EventWire<'_> = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let headers = w
            .headers
            .unwrap_or_default()
            .into_iter()
            .map(|h| {
                let name = join(h.name, h.name_base64, "name")?;
                let value = match (h.value, h.value_base64) {
                    (Some(None), None) => None,
                    (Some(Some(t)), None) => Some(t.into_owned().into_bytes()),
                    (None, Some(b)) => {
                        Some(base64::decode(&b).ok_or("value_base64 is not base64")?)
                    }
                    _ => return Err("exactly one of value and value_base64".to_string()),
                };
                Ok(EventHeader {
                    name,
                    value,
                    redacted_bytes: h.redacted_bytes,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let body = match w.body {
            Some(b) => EventBody {
                state: b.state,
                size_bytes: b.size_bytes,
                prefix: base64::decode(&b.prefix_base64).ok_or("prefix_base64 is not base64")?,
            },
            None => EventBody::default(),
        };
        Ok(Event {
            id: w.id,
            time_ms: time::parse_rfc3339(&w.time).ok_or("bad time")?,
            site: w.site,
            client: unsock(w.client)?,
            peer: unsock(w.peer)?,
            method: join(w.method, w.method_base64, "method")?,
            target: join(w.target, w.target_base64, "target")?,
            headers,
            body,
            decisions: w
                .decisions
                .into_iter()
                .map(decision_unwire)
                .collect::<Result<_, _>>()?,
            action: w.action,
            status: w.status,
            enforced_by: w.enforced_by,
            failure_reason: w.failure_reason,
            duration_ms: w.duration_ms,
            revision: w.revision,
            flags: w.flags,
            label: w.label,
        })
    }
}

fn decision_wire(d: &EngineDecision) -> EngineDecisionWire {
    EngineDecisionWire {
        config: d.config.clone(),
        engine: d.engine.clone(),
        mode: d.mode,
        phase: d.phase.clone(),
        duration_ms: d.duration_ms,
        decision: d.decision.as_ref().map(|d| DecisionWire {
            verdict: d.verdict,
            score: d.score,
            reason: d.reason.clone(),
            message: d.message.clone(),
            findings: d
                .findings
                .iter()
                .map(|f| FindingWire {
                    field: f.field.clone(),
                    class: f.class.clone(),
                    score: f.score,
                    range: RangeWire {
                        start: f.range.start,
                        end: f.range.end,
                    },
                    evidence_base64: f.evidence.as_ref().map(|e| base64::encode(&e.bytes)),
                    evidence_offset: f.evidence.as_ref().map(|e| e.offset),
                })
                .collect(),
            tags: d.tags.clone(),
        }),
        failure_reason: d.failure_reason,
    }
}

fn decision_unwire(w: EngineDecisionWire) -> Result<EngineDecision, String> {
    let decision = match w.decision {
        None => None,
        Some(d) => Some(EventDecision {
            verdict: d.verdict,
            score: d.score,
            reason: d.reason,
            message: d.message,
            findings: d
                .findings
                .into_iter()
                .map(|f| {
                    let evidence = match (f.evidence_base64, f.evidence_offset) {
                        (Some(b), Some(offset)) => Some(Evidence {
                            offset,
                            bytes: base64::decode(&b).ok_or("evidence_base64 is not base64")?,
                        }),
                        (None, None) => None,
                        _ => {
                            return Err(
                                "evidence_base64 and evidence_offset go together".to_string()
                            );
                        }
                    };
                    Ok(EventFinding {
                        field: f.field,
                        class: f.class,
                        score: f.score,
                        range: f.range.start..f.range.end,
                        evidence,
                    })
                })
                .collect::<Result<_, String>>()?,
            tags: d.tags,
        }),
    };
    Ok(EngineDecision {
        config: w.config,
        engine: w.engine,
        mode: w.mode,
        phase: w.phase,
        duration_ms: w.duration_ms,
        decision,
        failure_reason: w.failure_reason,
    })
}
