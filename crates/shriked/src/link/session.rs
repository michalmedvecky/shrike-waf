//! One upgraded link (C10 "Messages"): `hello` first, `hello_ack` within
//! the limit, then pings, the silence limit, `status` on change and
//! periodically, `error` `unsupported` for every request this daemon does
//! not serve, and the close handshake.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, sleep, sleep_until, timeout};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message, error::CapacityError};

use super::delivery::{self, Offer, Outcome};
use super::ids as ulid;
use super::status::{CLOSE_REASON, Code, PEER_TEXT, State, peer_text};
use super::transport::{MAX_MESSAGE, Ws, seconds};
use super::{Context, Timings};

/// The capabilities this daemon announces: only what it implements (C10
/// "Messages", issue #241). Events, labels and the gateway come later,
/// each with its capability.
pub const CAPABILITIES: [&str; 1] = ["config"];

/// Close codes (C10 "Messages").
pub mod close {
    /// Normal close.
    pub const NORMAL: u16 = 1000;
    /// Going away.
    pub const GOING_AWAY: u16 = 1001;
    /// No close frame (local only).
    pub const DROPPED: u16 = 1006;
    /// Message over the limit.
    pub const TOO_BIG: u16 = 1009;
    /// Credential rejected or revoked.
    pub const REJECTED: u16 = 4001;
    /// Superseded by a newer link of this instance.
    pub const SUPERSEDED: u16 = 4002;
    /// Protocol error, or `hello_ack` timeout.
    pub const PROTOCOL: u16 = 4003;
    /// Instance in conflict (clones).
    pub const CONFLICT: u16 = 4009;
}

/// How a link ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// Whether `hello_ack` arrived.
    pub was_up: bool,
    /// How long it was up.
    pub up_for: Duration,
    /// The close code: the peer's, ours, or `1006` for a drop.
    pub code: u16,
    /// Whether the control plane sent the close (else we closed or it
    /// dropped).
    pub by_peer: bool,
    /// The peer's close reason, cut and cleaned, or what happened.
    pub reason: String,
    /// The error to report, if the end is one.
    pub error: Option<(Code, String)>,
    /// The daemon is stopping.
    pub shutdown: bool,
}

/// A received envelope (C10 `Envelope`); unknown fields are ignored.
#[derive(Debug, Deserialize)]
struct InEnvelope {
    #[serde(rename = "type")]
    typ: String,
    id: String,
    #[serde(default)]
    reply_to: Option<String>,
    body: Value,
}

fn parse(text: &str) -> Result<InEnvelope, String> {
    let env: InEnvelope = serde_json::from_str(text)
        .map_err(|_| "a message is not an Envelope (type, id, body)".to_string())?;
    if !ulid::is_ulid(&env.id) {
        return Err("a message id is not a ULID".into());
    }
    if env.reply_to.as_deref().is_some_and(|r| !ulid::is_ulid(r)) {
        return Err("a message reply_to is neither null nor a ULID".into());
    }
    if !env.body.is_object() {
        return Err("a message body is not an object".into());
    }
    Ok(env)
}

/// What to do with one received message once the link is up.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    /// Nothing.
    Ignore,
    /// Answer with `error` `unsupported`.
    Unsupported,
    /// A `config_offer`.
    Offer,
    /// Log the control plane's `error`.
    LogError { code: String, message: String },
}

fn action(env: &InEnvelope) -> Action {
    match env.typ.as_str() {
        // Answers are never answered (C10 "Order and liveness").
        "hello_ack" | "config_result" | "event_label_ack" | "api_response" => Action::Ignore,
        "error" => Action::LogError {
            code: peer_text(
                env.body
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("internal"),
                64,
            ),
            message: peer_text(
                env.body
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                PEER_TEXT,
            ),
        },
        "config_offer" => Action::Offer,
        // Requests this daemon does not serve (no capability announced),
        // and unknown types.
        _ => Action::Unsupported,
    }
}

/// A message to send.
fn message(typ: &str, reply_to: Option<&str>, body: Value) -> Message {
    let env = json!({"type": typ, "id": ulid::new(), "reply_to": reply_to, "body": body});
    Message::text(env.to_string())
}

/// The `status` fingerprint: the status without what changes all the time
/// (`streams_in_flight`, `last_contact_at`), so that "on change" means a
/// change the control plane should see.
pub fn fingerprint(status: &Value) -> Value {
    let mut v = status.clone();
    if let Some(conns) = v.get_mut("connectors").and_then(Value::as_array_mut) {
        for c in conns {
            if let Some(o) = c.as_object_mut() {
                o.remove("streams_in_flight");
            }
        }
    }
    if let Some(cp) = v.get_mut("control_plane").and_then(Value::as_object_mut) {
        cp.remove("last_contact_at");
    }
    v
}

/// The reason of a close frame.
fn close_frame(code: u16, reason: &str) -> CloseFrame {
    CloseFrame {
        code: CloseCode::from(code),
        reason: peer_text(reason, CLOSE_REASON).into(),
    }
}

/// The offer being handled: its id, the work, and whether the activation
/// runs.
type Running<'a> = (
    String,
    Pin<Box<dyn Future<Output = Outcome> + 'a>>,
    Arc<AtomicBool>,
);

struct Session<'a> {
    ws: Ws,
    ctx: &'a Context,
    bearer: &'a str,
    shutdown: watch::Receiver<bool>,
    last_frame: Instant,
    up_at: Option<Instant>,
}

impl<'a> Session<'a> {
    fn t(&self) -> &Timings {
        &self.ctx.timings
    }

    fn end(&self, code: u16, by_peer: bool, reason: String, error: Option<(Code, String)>) -> End {
        End {
            was_up: self.up_at.is_some(),
            up_for: self.up_at.map_or(Duration::ZERO, |t| t.elapsed()),
            code,
            by_peer,
            reason,
            error,
            shutdown: false,
        }
    }

    /// Sends one message; a write that fails or stalls past the silence
    /// limit drops the link.
    async fn send(&mut self, msg: Message) -> Result<(), End> {
        let limit = self.t().silence;
        match timeout(limit, self.ws.send(msg)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(self.dropped(format!("writing to the control plane failed: {e}"))),
            Err(_) => Err(self.dropped(format!(
                "writing to the control plane made no progress for {}",
                seconds(limit)
            ))),
        }
    }

    fn dropped(&self, why: String) -> End {
        let url = &self.ctx.endpoint.url;
        self.end(
            close::DROPPED,
            false,
            why.clone(),
            Some((Code::Network, format!("the link to {url} dropped: {why}"))),
        )
    }

    /// Closes with `code` and waits, bounded, for the peer's close frame.
    async fn close(mut self, code: u16, reason: &str, error: Option<(Code, String)>) -> End {
        let wait = self.t().close_wait;
        let _ = timeout(wait, async {
            let _ = self.ws.close(Some(close_frame(code, reason))).await;
            while let Some(Ok(_)) = self.ws.next().await {}
        })
        .await;
        self.end(code, false, reason.to_owned(), error)
    }

    /// The peer closed: our answer was queued by the library; flush it by
    /// reading to the end, bounded (C10 enrolment rule 12: a close frame is
    /// answered, not dropped).
    async fn closed(mut self, frame: Option<CloseFrame>) -> End {
        let (code, reason) = match frame {
            Some(f) => (u16::from(f.code), peer_text(&f.reason, CLOSE_REASON)),
            None => (close::NORMAL, String::new()),
        };
        let wait = self.t().close_wait;
        let _ = timeout(wait, async {
            while let Some(Ok(_)) = self.ws.next().await {}
        })
        .await;
        self.end(code, true, reason, None)
    }

    fn protocol(&self, why: &str) -> (Code, String) {
        (
            Code::Protocol,
            format!(
                "the control plane {} broke the link protocol: {why}; report a bug",
                self.ctx.endpoint.url
            ),
        )
    }

    /// One frame read, or the end of the link. `Ok(None)` is a frame that
    /// needs nothing more (ping, pong).
    async fn on_frame(
        self,
        item: Option<Result<Message, WsError>>,
    ) -> Result<(Self, Option<String>), End> {
        match item {
            None => Err(self.dropped("the connection closed without a close frame".into())),
            Some(Ok(Message::Text(t))) => Ok((self, Some(t.as_str().to_owned()))),
            Some(Ok(Message::Close(frame))) => Err(self.closed(frame).await),
            Some(Ok(Message::Binary(_))) => {
                let e = self.protocol("a binary message (every message is a JSON text frame)");
                Err(self.close(close::PROTOCOL, "binary message", Some(e)).await)
            }
            Some(Ok(_)) => Ok((self, None)),
            Some(Err(WsError::Capacity(CapacityError::MessageTooLong { size, .. }))) => {
                let e = (
                    Code::Protocol,
                    format!(
                        "the control plane {} sent a message of {size} bytes, over the {MAX_MESSAGE}-byte limit",
                        self.ctx.endpoint.url
                    ),
                );
                Err(self
                    .close(close::TOO_BIG, "message over 2 MiB", Some(e))
                    .await)
            }
            Some(Err(e)) => Err(self.dropped(format!("reading failed: {e}"))),
        }
    }

    async fn run(mut self, hello_ack_wait: Duration) -> End {
        let hello = self.ctx.hello_body();
        let hello = message("hello", None, hello);
        let hello_id = match &hello {
            Message::Text(t) => serde_json::from_str::<Value>(t.as_str())
                .ok()
                .and_then(|v| v["id"].as_str().map(str::to_owned)),
            _ => None,
        };
        if let Err(end) = self.send(hello).await {
            return end;
        }
        // Wait for hello_ack; anything else first is a protocol error.
        let deadline = tokio::time::Instant::now() + hello_ack_wait;
        loop {
            let item = tokio::select! {
                item = self.ws.next() => item,
                _ = sleep_until(deadline) => {
                    let e = self.protocol(&format!("no hello_ack within {}", seconds(hello_ack_wait)));
                    return self.close(close::PROTOCOL, "no hello_ack in time", Some(e)).await;
                }
                _ = self.shutdown.changed() => return self.stop().await,
            };
            self.contact();
            let text = match self.on_frame(item).await {
                Ok((s, t)) => {
                    self = s;
                    match t {
                        Some(t) => t,
                        None => continue,
                    }
                }
                Err(end) => return end,
            };
            match parse(&text) {
                Ok(env) if env.typ == "hello_ack" => {
                    // Required by HelloAckMessage, and always sent by
                    // the control plane.
                    if env.reply_to.is_none() || env.reply_to != hello_id {
                        let e = self
                            .protocol("hello_ack does not answer this daemon's hello (reply_to)");
                        return self
                            .close(close::PROTOCOL, "hello_ack reply_to", Some(e))
                            .await;
                    }
                    break;
                }
                Ok(env) => {
                    let e = self.protocol(&format!("{} before hello_ack", peer_text(&env.typ, 64)));
                    return self
                        .close(close::PROTOCOL, "expected hello_ack", Some(e))
                        .await;
                }
                Err(why) => {
                    let e = self.protocol(&why);
                    return self
                        .close(close::PROTOCOL, "malformed message", Some(e))
                        .await;
                }
            }
        }
        self.up_at = Some(Instant::now());
        self.ctx.shared.set_state(State::Connected);
        self.ctx.shared.count("ok");
        tracing::info!(
            url = %self.ctx.endpoint.url,
            instance_id = self.ctx.instance_id(),
            "control plane link up"
        );
        self.up().await
    }

    fn contact(&mut self) {
        self.last_frame = Instant::now();
        self.ctx.shared.contact();
    }

    async fn stop(self) -> End {
        let mut end = self
            .close(close::GOING_AWAY, "shriked stopping", None)
            .await;
        end.shutdown = true;
        end
    }

    /// Starts handling `offer`.
    fn start(&self, offer: Offer) -> Running<'a> {
        let committing = Arc::new(AtomicBool::new(false));
        let id = offer.id.clone();
        tracing::info!(
            digest = offer.digest.as_str(),
            config_sets = ?offer.config_sets,
            "configuration offered by the control plane"
        );
        let work = Box::pin(delivery::handle(
            self.ctx,
            self.bearer,
            offer,
            Arc::clone(&committing),
        ));
        (id, work, committing)
    }

    /// Answers offer `id` with `outcome` (`config_result`), counts and
    /// logs it (C10 "Logs").
    async fn answer(&mut self, id: &str, digest: &str, outcome: Outcome) -> Result<(), End> {
        self.ctx.shared.count_delivery(outcome.outcome);
        let first = outcome
            .errors
            .first()
            .and_then(|e| e["message"].as_str())
            .unwrap_or("")
            .to_owned();
        match outcome.outcome {
            "activated" => tracing::info!(
                digest,
                revision = outcome.revision,
                replaced = outcome.replaced.len(),
                "delivery activated"
            ),
            "rejected" => tracing::error!(
                digest,
                revision = outcome.revision,
                errors = outcome.errors.len() + outcome.errors_omitted,
                first_error = first.as_str(),
                "delivery rejected; the running configuration stays"
            ),
            "failed" => tracing::warn!(
                digest,
                error = first.as_str(),
                "delivery failed; the running configuration stays, and the control plane offers it again"
            ),
            "superseded" => tracing::warn!(
                digest,
                "delivery superseded by a newer offer before it was activated"
            ),
            o => tracing::info!(
                digest,
                outcome = o,
                revision = outcome.revision,
                "delivery answered"
            ),
        }
        self.send(message("config_result", Some(id), outcome.body()))
            .await
    }

    async fn up(mut self) -> End {
        let t = self.t().clone();
        // C10 rule 5: one offer at a time. A newer one supersedes the
        // running one, unless that is activating: then it waits (only the
        // newest waiting one is kept).
        let mut running: Option<(Running<'a>, String)> = None;
        let mut queued: Option<Offer> = None;
        let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + t.ping, t.ping);
        let mut status_tick = tokio::time::interval(t.status_min);
        // A late tick (a slow write) shifts the next ones rather than
        // firing a burst.
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        status_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut sent: Option<(Value, Instant)> = None;
        loop {
            let silence_at = tokio::time::Instant::from_std(self.last_frame + t.silence);
            let work = async {
                match running.as_mut() {
                    Some(((_, w, _), _)) => w.as_mut().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = self.shutdown.changed() => return self.stop().await,
                outcome = work => {
                    let Some(((id, _, _), digest)) = running.take() else { continue };
                    if let Err(end) = self.answer(&id, &digest, outcome).await {
                        return end;
                    }
                    if let Some(next) = queued.take() {
                        let digest = next.digest.clone();
                        running = Some((self.start(next), digest));
                    }
                }
                _ = sleep_until(silence_at) => {
                    return self.dropped(format!("no frame from the control plane for {}", seconds(t.silence)));
                }
                _ = ping.tick() => {
                    if let Err(end) = self.send(Message::Ping(Default::default())).await {
                        return end;
                    }
                }
                _ = status_tick.tick() => {
                    // The status reads the configuration manager, whose
                    // lock an activation holds while it builds engines:
                    // skipped meanwhile, so that pings and reads go on.
                    // Exact, as the flag is set and cleared on this
                    // thread.
                    if running.as_ref().is_some_and(|((_, _, c), _)| c.load(Ordering::SeqCst)) {
                        continue;
                    }
                    let status = self.ctx.status();
                    let fp = fingerprint(&status);
                    let due = match &sent {
                        None => true,
                        // Ticks come every status_min: send at the last
                        // tick that keeps the gap within status_max.
                        Some((last, at)) => *last != fp || at.elapsed() + t.status_min > t.status_max,
                    };
                    if due {
                        let body = json!({"time": crate::log::format_time(SystemTime::now()), "status": status});
                        if let Err(end) = self.send(message("status", None, body)).await {
                            return end;
                        }
                        sent = Some((fp, Instant::now()));
                    }
                }
                item = self.ws.next() => {
                    self.contact();
                    let text = match self.on_frame(item).await {
                        Ok((s, t)) => { self = s; match t { Some(t) => t, None => continue } }
                        Err(end) => return end,
                    };
                    let env = match parse(&text) {
                        Ok(env) => env,
                        Err(why) => {
                            let e = self.protocol(&why);
                            return self.close(close::PROTOCOL, "malformed message", Some(e)).await;
                        }
                    };
                    match action(&env) {
                        Action::Ignore => {}
                        Action::Offer => match delivery::parse_offer(&env.id, &env.body) {
                            // Answered like any offer, with config_result
                            // failed and the active revision (the envelope
                            // always has an id to answer).
                            Err(why) => {
                                let revision = (self.ctx.sources.revision)();
                                let digest = peer_text(env.body.get("digest").and_then(Value::as_str).unwrap_or(""), 80);
                                if let Err(end) = self.answer(&env.id, &digest, Outcome::failed(revision, why)).await {
                                    return end;
                                }
                            }
                            Ok(offer) => {
                                let revision = (self.ctx.sources.revision)();
                                let busy = running.as_ref().is_some_and(|((_, _, c), _)| c.load(Ordering::SeqCst));
                                let superseded = if busy {
                                    queued.replace(offer).map(|q| (q.id, q.digest))
                                } else {
                                    let old = running.take().map(|((id, _, _), d)| (id, d));
                                    let digest = offer.digest.clone();
                                    running = Some((self.start(offer), digest));
                                    old
                                };
                                if let Some((id, digest)) = superseded
                                    && let Err(end) = self.answer(&id, &digest, Outcome::plain("superseded", revision)).await
                                {
                                    return end;
                                }
                            }
                        },
                        Action::LogError { code, message } => tracing::warn!(
                            code = code.as_str(),
                            message = message.as_str(),
                            reply_to = env.reply_to.as_deref(),
                            "the control plane answered a message with an error; not resent"
                        ),
                        Action::Unsupported => {
                            let body = json!({
                                "code": "unsupported",
                                "message": format!(
                                    "message type {} is not supported by this daemon (capabilities: config)",
                                    peer_text(&env.typ, 64)
                                ),
                            });
                            if let Err(end) = self.send(message("error", Some(&env.id), body)).await {
                                return end;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Runs one upgraded link until it ends.
pub async fn run(ws: Ws, ctx: &Context, bearer: &str, shutdown: watch::Receiver<bool>) -> End {
    let session = Session {
        ws,
        ctx,
        bearer,
        shutdown,
        last_frame: Instant::now(),
        up_at: None,
    };
    let wait = ctx.timings.hello_ack;
    session.run(wait).await
}

/// Sleeps `d`, or less if the daemon stops; true when it stops.
pub async fn sleep_or_stop(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        _ = sleep(d) => false,
        _ = shutdown.changed() => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";

    #[test]
    fn envelopes_are_checked() {
        let ok = format!(r#"{{"type":"config_offer","id":"{ID}","body":{{}},"extra":1}}"#);
        let env = parse(&ok).unwrap();
        assert_eq!(env.typ, "config_offer");
        assert_eq!(action(&env), Action::Offer);
        for bad in [
            "not json".to_string(),
            r#"{"type":"x","id":"nope","body":{}}"#.to_string(),
            format!(r#"{{"type":"x","id":"{ID}","body":[]}}"#),
            format!(r#"{{"type":"x","id":"{ID}","reply_to":"nope","body":{{}}}}"#),
            format!(r#"{{"id":"{ID}","body":{{}}}}"#),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let null_reply = format!(r#"{{"type":"x","id":"{ID}","reply_to":null,"body":{{}}}}"#);
        assert!(parse(&null_reply).unwrap().reply_to.is_none());
    }

    #[test]
    fn answers_are_never_answered() {
        for typ in [
            "hello_ack",
            "config_result",
            "event_label_ack",
            "api_response",
        ] {
            let env = parse(&format!(r#"{{"type":"{typ}","id":"{ID}","body":{{}}}}"#)).unwrap();
            assert_eq!(action(&env), Action::Ignore, "{typ}");
        }
        for typ in ["event_label", "api_request", "hello", "status", "later"] {
            let env = parse(&format!(r#"{{"type":"{typ}","id":"{ID}","body":{{}}}}"#)).unwrap();
            assert_eq!(action(&env), Action::Unsupported, "{typ}");
        }
        let env = parse(&format!(
            r#"{{"type":"error","id":"{ID}","reply_to":"{ID}","body":{{"code":"bad_request","message":"no\nway{}"}}}}"#,
            "x".repeat(600)
        ))
        .unwrap();
        let Action::LogError { code, message } = action(&env) else {
            panic!()
        };
        assert_eq!(code, "bad_request");
        assert!(
            message.starts_with("no?way") && message.len() <= 512,
            "{message}"
        );
    }

    #[test]
    fn messages_have_an_envelope() {
        let Message::Text(t) = message("error", Some(ID), json!({"code": "unsupported"})) else {
            panic!()
        };
        let v: Value = serde_json::from_str(t.as_str()).unwrap();
        assert_eq!(v["type"], "error");
        assert_eq!(v["reply_to"], ID);
        assert!(ulid::is_ulid(v["id"].as_str().unwrap()));
        let Message::Text(t) = message("hello", None, json!({})) else {
            panic!()
        };
        let v: Value = serde_json::from_str(t.as_str()).unwrap();
        assert!(v["reply_to"].is_null());
    }

    #[test]
    fn fingerprint_ignores_volatile_fields() {
        let a = json!({"revision": 3, "connectors": [{"kind": "unix", "streams_in_flight": 4}],
            "control_plane": {"state": "connected", "last_contact_at": "2026-12-28T10:00:00.000Z"}});
        let mut b = a.clone();
        b["connectors"][0]["streams_in_flight"] = 9.into();
        b["control_plane"]["last_contact_at"] = "2026-12-28T10:00:15.000Z".into();
        assert_eq!(fingerprint(&a), fingerprint(&b));
        b["revision"] = 4.into();
        assert_ne!(fingerprint(&a), fingerprint(&b));
    }

    #[test]
    fn close_reasons_are_cut() {
        let f = close_frame(4003, &"x".repeat(200));
        assert!(f.reason.len() <= 123);
        assert_eq!(u16::from(f.code), 4003);
    }
}
