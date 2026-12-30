//! One connector connection (spec 5.4, contract C2 "Session requirements").
//!
//! A reader loop decodes frames and dispatches them; every stream runs in
//! its own task, which sends its verdicts through a writer task. The reader
//! enforces the session rules: HELLO first and within the HELLO timeout,
//! the rest of a started frame within the frame timeout, increasing stream
//! ids, REQ_BODY only after NEED_BODY, the stream limit. A malformed frame
//! or a broken session rule closes this connection only, after an optional
//! ERROR `PROTOCOL_ERROR` on stream 0 (spec 11.2 case 9).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use shrike_core::pipeline::{BODY_WAIT, Run, Sites, Step};
use shrike_core::{
    Action, BodyState, Client, Header, HttpVersion, Outcome, Request, Transaction, TransactionId,
};
use shrike_proto::{
    self as proto, ErrorCode, ErrorFrame, Frame, HEADER_LEN, HelloAck, Payload, ReqHeaders, Verdict,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::AbortHandle;

use crate::connections::{Connections, Registered};
use crate::id::IdGen;
use crate::report::{Observers, ReportSink};
use crate::stats::Stats;

/// Timeouts and limits of the connector protocol (C2 "Session
/// requirements", C4). Fixed in the daemon configuration; adjustable here
/// so the tests need not wait 5 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// HELLO must arrive within this time after accept.
    pub hello_timeout: Duration,
    /// The rest of a started frame must arrive within this time.
    pub frame_timeout: Duration,
    /// Connections served at once; more are closed at once.
    pub max_connections: usize,
    /// How long a graceful stop waits for streams in flight (spec 6.1).
    pub drain_timeout: Duration,
    /// After NEED_BODY, the longest wait for the next REQ_BODY frame (an
    /// idle limit, spec 3.6); the transaction deadline is paused meanwhile.
    pub body_wait: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            hello_timeout: Duration::from_secs(5),
            frame_timeout: Duration::from_secs(5),
            max_connections: 256,
            drain_timeout: Duration::from_secs(5),
            body_wait: BODY_WAIT,
        }
    }
}

/// What every connection shares.
pub(crate) struct Shared {
    pub active: Arc<ArcSwap<Sites>>,
    pub stats: Arc<Stats>,
    pub sink: Arc<dyn ReportSink>,
    pub observers: Observers,
    pub ids: IdGen,
    pub limits: Limits,
    pub instance: String,
    pub max_streams: u32,
    pub shutdown: watch::Receiver<bool>,
    pub connections: Arc<Connections>,
}

/// Frames waiting for the writer, per connection. Verdicts are small; a
/// full queue means the connector is not reading, and streams wait.
const WRITE_QUEUE: usize = 1024;
/// The verdict reason when the site name resolves to no Site and there is
/// no Site `default` (#63 M3). Not one of the connector's own failure
/// reasons (`timeout`, `unavailable`, `overloaded`, `error`).
const UNKNOWN_SITE: &[u8] = b"unknown_site";
/// REQ_BODY frames buffered per stream before the reader waits.
const BODY_QUEUE: usize = 16;

struct StreamEntry {
    body: mpsc::Sender<BodyChunk>,
    wants_body: Arc<AtomicBool>,
    task: AbortHandle,
}

struct BodyChunk {
    data: Bytes,
    last: bool,
    truncated: bool,
}

type Streams = Arc<Mutex<HashMap<u64, StreamEntry>>>;

fn lock(s: &Streams) -> std::sync::MutexGuard<'_, HashMap<u64, StreamEntry>> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The connector closed it or the socket failed.
    Closed,
    /// A malformed frame or a broken session rule.
    Protocol(&'static str),
    /// The connector sent ERROR on stream 0.
    PeerError,
    /// Graceful stop, after the streams in flight were answered.
    Drained,
    /// The connector stopped reading: a write made no progress for the
    /// frame timeout.
    Stalled,
}

/// Serves one connection until it ends.
pub(crate) async fn serve<S>(
    io: S,
    shared: Arc<Shared>,
    listener: &'static str,
    peer: Option<SocketAddr>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    shared
        .stats
        .connections_of(listener)
        .fetch_add(1, Ordering::Relaxed);
    let (rd, wr) = tokio::io::split(io);
    let (out, out_rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE);
    let writer = tokio::spawn(write_loop(wr, out_rx, shared.limits.frame_timeout));
    let mut conn = Conn {
        shared: Arc::clone(&shared),
        out,
        streams: Arc::new(Mutex::new(HashMap::new())),
        done: Arc::new(Notify::new()),
        last_stream: 0,
        hello: None,
        listener,
        peer,
        accepted: SystemTime::now(),
        registered: None,
    };
    let end = conn.read_loop(rd).await;
    // Streams still running have nobody to answer to (or the connection
    // broke): drop them. Their engines are cancel-safe (contract C1).
    let left: Vec<StreamEntry> = lock(&conn.streams).drain().map(|(_, e)| e).collect();
    for e in &left {
        e.task.abort();
    }
    match end {
        End::Protocol(what) => {
            shared.stats.protocol_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                listener,
                connector = conn.hello.as_deref().unwrap_or(""),
                error = what,
                "connector connection closed: protocol error"
            );
            let msg = format!("protocol error: {what}");
            conn.send_error(0, ErrorCode::PROTOCOL_ERROR, msg.as_bytes())
                .await;
        }
        End::Stalled => {
            shared.stats.protocol_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                listener,
                connector = conn.hello.as_deref().unwrap_or(""),
                "connector connection closed: the connector stopped reading"
            );
        }
        End::PeerError | End::Closed | End::Drained => {
            if conn.hello.is_some() {
                tracing::info!(
                    listener,
                    connector = conn.hello.as_deref().unwrap_or(""),
                    reason = match end {
                        End::PeerError => "connector sent ERROR",
                        End::Drained => "daemon stopping",
                        _ => "closed",
                    },
                    "connector disconnected"
                );
            }
        }
    }
    drop(conn);
    // The writer ends once every sender is gone: the aborted stream tasks
    // drop theirs when they are dropped. Bounded, in case a task is slow
    // to go away or the connector stopped reading.
    let mut writer = writer;
    if tokio::time::timeout(Duration::from_secs(1), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
    shared
        .stats
        .connections_of(listener)
        .fetch_sub(1, Ordering::Relaxed);
}

/// Writes queued frames. A write that makes no progress for `stall` (the
/// connector stopped reading) ends the writer; the reader sees the closed
/// queue and ends the connection, so a stuck peer cannot pin it.
async fn write_loop<W: AsyncWrite>(wr: W, mut rx: mpsc::Receiver<Vec<u8>>, stall: Duration) {
    let mut wr = std::pin::pin!(wr);
    while let Some(frame) = rx.recv().await {
        if !matches!(
            tokio::time::timeout(stall, wr.write_all(&frame)).await,
            Ok(Ok(()))
        ) {
            return;
        }
        // Write what else is queued before flushing.
        while let Ok(frame) = rx.try_recv() {
            if !matches!(
                tokio::time::timeout(stall, wr.write_all(&frame)).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
        if !matches!(tokio::time::timeout(stall, wr.flush()).await, Ok(Ok(()))) {
            return;
        }
    }
    let _ = tokio::time::timeout(stall, wr.shutdown()).await;
}

struct Conn {
    shared: Arc<Shared>,
    out: mpsc::Sender<Vec<u8>>,
    streams: Streams,
    done: Arc<Notify>,
    last_stream: u64,
    /// The connector kind and version from HELLO, once received.
    hello: Option<String>,
    listener: &'static str,
    peer: Option<SocketAddr>,
    accepted: SystemTime,
    /// The entry in the list of connectors (`GET /v1/status`), from HELLO.
    registered: Option<Registered>,
}

fn encode(frame: &Frame<'_>) -> Option<Vec<u8>> {
    let len = frame.encoded_len().ok()?;
    let mut buf = vec![0; len];
    frame.encode(&mut buf).ok()?;
    Some(buf)
}

/// Printable ASCII, at most 64 bytes: connector-supplied identification
/// goes into logs, so it is bounded and stripped of control characters.
fn printable(b: &[u8]) -> String {
    b.iter()
        .take(64)
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect()
}

impl Conn {
    async fn send(&self, frame: &Frame<'_>) {
        if let Some(buf) = encode(frame) {
            let _ = self.out.send(buf).await;
        }
    }

    async fn send_error(&self, stream_id: u64, code: ErrorCode, message: &[u8]) {
        self.send(&Frame {
            stream_id,
            payload: Payload::Error(ErrorFrame { code, message }),
        })
        .await;
    }

    async fn read_loop<R: AsyncRead + Unpin>(&mut self, mut rd: R) -> End {
        let limits = self.shared.limits;
        let mut shutdown = self.shared.shutdown.clone();
        let mut stopping = *shutdown.borrow();
        let hello_deadline = Instant::now() + limits.hello_timeout;
        let mut buf = BytesMut::with_capacity(8192);
        let mut frame_started: Option<Instant> = None;
        loop {
            // Dispatch every complete frame in the buffer.
            let mut dispatched = false;
            loop {
                if buf.len() < HEADER_LEN {
                    break;
                }
                let header = match proto::decode_header(&buf) {
                    Ok(h) => h,
                    Err(e) => return End::Protocol(e.name()),
                };
                let len = header.frame_len();
                if buf.len() < len {
                    buf.reserve(len - buf.len());
                    break;
                }
                let bytes = buf.split_to(len).freeze();
                let frame = match proto::decode_frame(&bytes) {
                    Ok((f, _)) => f,
                    Err(e) => return End::Protocol(e.name()),
                };
                dispatched = true;
                if let Some(end) = self.dispatch(frame, &bytes, stopping).await {
                    return end;
                }
            }
            // The frame timeout runs from the start of the frame now
            // incomplete in the buffer: a frame completed in this pass
            // restarts it (C2: each frame must complete within 5 s).
            if self.out.is_closed() {
                return End::Stalled;
            }
            if buf.is_empty() {
                frame_started = None;
            } else if dispatched || frame_started.is_none() {
                frame_started = Some(Instant::now());
            }
            if stopping && lock(&self.streams).is_empty() {
                return End::Drained;
            }
            let deadline = if self.hello.is_none() {
                Some(hello_deadline)
            } else {
                frame_started.map(|t| t + limits.frame_timeout)
            };
            if buf.capacity() - buf.len() < 4096 {
                buf.reserve(8192);
            }
            let read = async {
                match deadline {
                    Some(d) => tokio::time::timeout_at(d.into(), rd.read_buf(&mut buf))
                        .await
                        .ok(),
                    None => Some(rd.read_buf(&mut buf).await),
                }
            };
            tokio::select! {
                r = read => match r {
                    None => {
                        return End::Protocol(if self.hello.is_none() {
                            "hello_timeout"
                        } else {
                            "frame_timeout"
                        });
                    }
                    Some(Ok(0)) | Some(Err(_)) => return End::Closed,
                    Some(Ok(_)) => {}
                },
                _ = shutdown.changed(), if !stopping => {
                    stopping = true;
                }
                _ = self.done.notified(), if stopping => {}
                // The writer gave up (the connector stopped reading).
                _ = self.out.closed() => return End::Stalled,
            }
        }
    }

    /// Handles one frame. Returns `Some` when the connection must end.
    async fn dispatch(&mut self, frame: Frame<'_>, bytes: &Bytes, stopping: bool) -> Option<End> {
        let id = frame.stream_id;
        if self.hello.is_none() {
            let Payload::Hello(h) = frame.payload else {
                return Some(End::Protocol("hello_expected"));
            };
            if h.version == 0 {
                self.send_error(
                    0,
                    ErrorCode::UNSUPPORTED_VERSION,
                    b"protocol version 1 is the lowest supported",
                )
                .await;
                return Some(End::Closed);
            }
            let instance = self.shared.instance.as_bytes();
            let daemon_version = env!("CARGO_PKG_VERSION").as_bytes();
            self.send(&Frame {
                stream_id: 0,
                payload: Payload::HelloAck(HelloAck {
                    version: h.version.min(proto::PROTOCOL_VERSION),
                    daemon_version,
                    instance_id: instance,
                    max_streams: self.shared.max_streams.max(1),
                }),
            })
            .await;
            let name = format!(
                "{} {} pid {}",
                printable(h.connector_kind),
                printable(h.connector_version),
                h.pid
            );
            tracing::info!(
                connector = name.as_str(),
                version = h.version.min(proto::PROTOCOL_VERSION),
                "connector connected"
            );
            self.hello = Some(name);
            let streams = Arc::clone(&self.streams);
            self.registered = Some(self.shared.connections.register(
                self.listener,
                (self.listener == "unix" && h.pid != 0).then_some(h.pid),
                self.peer,
                self.accepted,
                Box::new(move || lock(&streams).len()),
            ));
            return None;
        }
        match frame.payload {
            Payload::Hello(_) => return Some(End::Protocol("duplicate_hello")),
            Payload::HelloAck(_) | Payload::Verdict(_) => {
                return Some(End::Protocol("frame_not_for_daemon"));
            }
            Payload::ReqHeaders(h) => {
                if id <= self.last_stream {
                    return Some(End::Protocol("stream_id_not_increasing"));
                }
                self.last_stream = id;
                if stopping {
                    self.send_error(id, ErrorCode::SHUTTING_DOWN, b"daemon is stopping")
                        .await;
                    return None;
                }
                if lock(&self.streams).len() >= self.shared.max_streams as usize {
                    self.shared
                        .stats
                        .streams_overloaded
                        .fetch_add(1, Ordering::Relaxed);
                    self.send_error(id, ErrorCode::OVERLOADED, b"stream limit reached")
                        .await;
                    return None;
                }
                let tx = transaction(self.shared.ids.next_id(), &h, bytes);
                self.start_stream(id, tx);
            }
            Payload::ReqBody(b) => {
                let entry = {
                    let streams = lock(&self.streams);
                    streams
                        .get(&id)
                        .map(|e| (e.body.clone(), e.wants_body.load(Ordering::Acquire)))
                };
                match entry {
                    // The stream already ended (verdict at the deadline,
                    // ABORT): late body frames are dropped.
                    None if id <= self.last_stream => {}
                    None => {
                        self.send_error(
                            id,
                            ErrorCode::PROTOCOL_ERROR,
                            b"REQ_BODY for a stream that was never opened",
                        )
                        .await;
                    }
                    Some((_, false)) => {
                        if let Some(e) = lock(&self.streams).remove(&id) {
                            e.task.abort();
                        }
                        self.send_error(
                            id,
                            ErrorCode::PROTOCOL_ERROR,
                            b"REQ_BODY before NEED_BODY",
                        )
                        .await;
                    }
                    Some((tx, true)) => {
                        let chunk = BodyChunk {
                            data: bytes.slice_ref(b.data),
                            last: b.last,
                            truncated: b.truncated,
                        };
                        // Fails only when the stream has finished.
                        let _ = tx.send(chunk).await;
                    }
                }
            }
            Payload::Abort => self.drop_stream(id),
            Payload::Error(_) if id == 0 => return Some(End::PeerError),
            Payload::Error(_) => self.drop_stream(id),
            Payload::Ping(data) => {
                self.send(&Frame {
                    stream_id: id,
                    payload: Payload::Pong(data),
                })
                .await;
            }
            Payload::Pong(_) | Payload::Extension { .. } => {}
        }
        None
    }

    fn drop_stream(&self, id: u64) {
        if let Some(e) = lock(&self.streams).remove(&id) {
            e.task.abort();
            self.shared.stats.aborted.fetch_add(1, Ordering::Relaxed);
            self.done.notify_one();
        }
    }

    fn start_stream(&self, id: u64, tx: Transaction) {
        let received = Instant::now();
        let (body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
        let wants_body = Arc::new(AtomicBool::new(false));
        let guard = StreamGuard {
            id,
            streams: Arc::clone(&self.streams),
            done: Arc::clone(&self.done),
            stats: Arc::clone(&self.shared.stats),
        };
        self.shared
            .stats
            .streams_in_flight
            .fetch_add(1, Ordering::Relaxed);
        let ctx = StreamCtx {
            shared: Arc::clone(&self.shared),
            out: self.out.clone(),
            id,
            wants_body: Arc::clone(&wants_body),
        };
        // Hold the lock while spawning, so the task cannot finish and
        // remove its entry before the entry exists.
        let mut streams = lock(&self.streams);
        let task = tokio::spawn(async move {
            let _guard = guard;
            let out = ctx.out.clone();
            let result = CatchUnwind(Box::pin(ctx.run(tx, received, body_rx))).await;
            if result.is_err() {
                // A bug in the daemon, not in an engine (those are caught
                // by the pipeline): answer the stream so the connector
                // applies its fail mode at once instead of timing out.
                let frame = Frame {
                    stream_id: id,
                    payload: Payload::Error(ErrorFrame {
                        code: ErrorCode::INTERNAL,
                        message: b"internal error",
                    }),
                };
                if let Some(buf) = encode(&frame) {
                    let _ = out.send(buf).await;
                }
            }
        });
        streams.insert(
            id,
            StreamEntry {
                body: body_tx,
                wants_body,
                task: task.abort_handle(),
            },
        );
    }
}

/// Removes a stream's entry and counts it out when its task ends, however
/// it ends (verdict, abort, panic).
struct StreamGuard {
    id: u64,
    streams: Streams,
    done: Arc<Notify>,
    stats: Arc<Stats>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        lock(&self.streams).remove(&self.id);
        self.stats.streams_in_flight.fetch_sub(1, Ordering::Relaxed);
        self.done.notify_one();
    }
}

/// Builds the transaction from REQ_HEADERS. Byte strings are shared with
/// the frame buffer, not copied.
fn transaction(id: TransactionId, h: &ReqHeaders<'_>, bytes: &Bytes) -> Transaction {
    let version = match h.http_version {
        proto::HttpVersion::Http10 => HttpVersion::Http10,
        proto::HttpVersion::Http11 => HttpVersion::Http11,
        proto::HttpVersion::Http2 => HttpVersion::Http20,
        proto::HttpVersion::Http3 => HttpVersion::Http30,
    };
    let mut request = Request::new(
        bytes.slice_ref(h.method),
        bytes.slice_ref(h.target),
        version,
    );
    request.tls = h.tls;
    request.has_body = !h.no_body;
    request.content_length = h.content_length;
    request.headers = h
        .headers
        .iter()
        .map(|(name, value)| Header {
            name: bytes.slice_ref(name),
            value: bytes.slice_ref(value),
        })
        .collect();
    // A site name that is not UTF-8 matches no Site; the pipeline then
    // uses `default` (spec 6.3 rule 4).
    let site: Arc<str> = Arc::from(std::str::from_utf8(h.site).unwrap_or(""));
    Transaction::new(
        id,
        site,
        Client {
            peer: h.peer,
            address: h.client,
        },
        request,
    )
}

struct StreamCtx {
    shared: Arc<Shared>,
    out: mpsc::Sender<Vec<u8>>,
    id: u64,
    wants_body: Arc<AtomicBool>,
}

impl StreamCtx {
    async fn send_verdict(&self, v: Verdict<'_>) {
        let frame = Frame {
            stream_id: self.id,
            payload: Payload::Verdict(v),
        };
        let buf = encode(&frame).or_else(|| {
            // Only a bad block status can fail to encode, and the resource
            // validation rules it out; fail open if it ever happens.
            tracing::error!("cannot encode verdict; allowing the request");
            encode(&Frame {
                stream_id: self.id,
                payload: Payload::Verdict(Verdict {
                    action: proto::Action::Allow,
                    status: 0,
                    reason: b"",
                    score: 0,
                    body_limit: 0,
                    ..v
                }),
            })
        });
        if let Some(buf) = buf {
            let _ = self.out.send(buf).await;
        }
    }

    async fn run(
        self,
        mut tx: Transaction,
        received: Instant,
        mut body_rx: mpsc::Receiver<BodyChunk>,
    ) {
        let stats = &self.shared.stats;
        let active = self.shared.active.load_full();
        let id = tx.id().to_bytes();
        let Some(mut run) = active.start(tx.site(), &tx, received) else {
            self.send_verdict(Verdict {
                action: proto::Action::Allow,
                status: 0,
                id,
                score: 0,
                reason: UNKNOWN_SITE,
                body_limit: 0,
            })
            .await;
            stats.unknown_site.fetch_add(1, Ordering::Relaxed);
            stats.site_notices.unknown(tx.site());
            return;
        };
        let fallback = **run.site().name() != *tx.site();
        let mut body_wait = Duration::ZERO;
        let outcome = match run.request_headers(&tx).await {
            Step::Done(o) => o,
            Step::NeedBody { max_bytes } => {
                self.wants_body.store(true, Ordering::Release);
                self.send_verdict(Verdict {
                    action: proto::Action::NeedBody,
                    status: 0,
                    id,
                    score: 0,
                    reason: b"",
                    body_limit: u32::try_from(max_bytes).unwrap_or(u32::MAX),
                })
                .await;
                // The pipeline pauses the deadline until the body arrives
                // (spec 3.6); `body_wait` bounds the gap between frames.
                let idle = self.shared.limits.body_wait;
                let waiting = Instant::now();
                let body = collect_body(&mut body_rx, max_bytes, idle).await;
                body_wait = waiting.elapsed();
                match body {
                    Body::Done(body, state) => run.request_body(&mut tx, body, state).await,
                    // The connection is gone; nobody waits for a verdict.
                    Body::Gone => return,
                    Body::Idle => run.expire(),
                }
            }
        };
        drop(body_rx);
        // The verdict goes out first, so bookkeeping never delays it; a
        // reader of the counters can see it before they change (#287).
        // Nothing below may await: a connection that closes aborts its
        // stream tasks at their next await point, and the transaction's
        // counters, event and log phase must not be lost with it.
        self.send_verdict(verdict(&outcome, &run, id)).await;
        if fallback {
            stats.site_notices.fallback(tx.site());
        }
        let site = Arc::clone(run.site());
        let (report, observer) = run.finish();
        stats.record(&site, &report, body_wait);
        self.shared.sink.record(&tx, &report);
        if !observer.is_empty() {
            self.shared.observers.submit(observer, tx);
        }
    }
}

/// How the wait for a body ended.
#[derive(Debug, PartialEq)]
enum Body {
    Done(Bytes, BodyState),
    /// The connection went away first.
    Gone,
    /// No body frame arrived for the idle limit.
    Idle,
}

/// Collects body frames up to `max_bytes`, waiting at most `idle` for each
/// frame (an idle limit, like nginx's `client_body_timeout`, not a limit
/// on the whole upload).
async fn collect_body(rx: &mut mpsc::Receiver<BodyChunk>, max_bytes: u64, idle: Duration) -> Body {
    let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut body = BytesMut::new();
    loop {
        let chunk = match tokio::time::timeout(idle, rx.recv()).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return Body::Gone,
            Err(_) => return Body::Idle,
        };
        let room = max - body.len();
        let over = chunk.data.len() > room;
        body.extend_from_slice(&chunk.data[..chunk.data.len().min(room)]);
        if over || chunk.truncated {
            return Body::Done(body.freeze(), BodyState::Truncated);
        }
        if chunk.last {
            return Body::Done(body.freeze(), BodyState::Complete);
        }
    }
}

/// The final VERDICT for an outcome (spec 5.3). `fail_open` is ALLOW,
/// `fail_closed` is BLOCK with 503. The reason is the enforcing engine's
/// reason, or the failure reason when a fail mode applied. The score is
/// the highest score any engine gave, as 0 to 100.
fn verdict<'a>(outcome: &Outcome, run: &'a Run, id: [u8; 16]) -> Verdict<'a> {
    let score = run
        .records()
        .iter()
        .filter_map(|r| r.decision.as_ref().map(|d| d.score.get()))
        .fold(0.0f64, f64::max);
    let score = (score * 100.0).round().clamp(0.0, 100.0) as u8;
    let reason: &'a [u8] = match (&outcome.failure, &outcome.config) {
        (Some(f), _) => f.as_str().as_bytes(),
        (None, Some(config)) => run
            .records()
            .iter()
            .rev()
            .find(|r| r.config == *config)
            .and_then(|r| r.decision.as_ref())
            .map_or(&b""[..], |d| d.reason.as_str().as_bytes()),
        (None, None) => b"",
    };
    let (action, status) = match outcome.action {
        Action::Block | Action::FailClosed => (
            proto::Action::Block,
            outcome.status.unwrap_or(Verdict::FALLBACK_BLOCK_STATUS),
        ),
        // allow, fail_open, and any action added later: let it through.
        _ => (proto::Action::Allow, 0),
    };
    Verdict {
        action,
        status,
        id,
        score,
        reason,
        body_limit: 0,
    }
}

/// A future that turns a panic while polling into `Err(())`.
struct CatchUnwind<F>(Pin<Box<F>>);

impl<F: Future> Future for CatchUnwind<F> {
    type Output = Result<F::Output, ()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.0.as_mut();
        match std::panic::catch_unwind(AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(Err(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn body_is_cut_at_the_limit() {
        let (tx, mut rx) = mpsc::channel(4);
        let chunk = |d: &'static [u8], last| BodyChunk {
            data: Bytes::from_static(d),
            last,
            truncated: false,
        };
        let idle = Duration::from_secs(5);
        tx.send(chunk(b"abc", false)).await.unwrap();
        tx.send(chunk(b"def", true)).await.unwrap();
        assert_eq!(
            collect_body(&mut rx, 4, idle).await,
            Body::Done(Bytes::from_static(b"abcd"), BodyState::Truncated)
        );
        tx.send(chunk(b"ab", false)).await.unwrap();
        tx.send(chunk(b"", true)).await.unwrap();
        assert_eq!(
            collect_body(&mut rx, 4, idle).await,
            Body::Done(Bytes::from_static(b"ab"), BodyState::Complete)
        );
        drop(tx);
        assert_eq!(collect_body(&mut rx, 4, idle).await, Body::Gone);
    }

    /// Review R2: the body wait is an idle limit; each frame restarts it.
    #[tokio::test]
    async fn body_wait_is_an_idle_limit() {
        let (tx, mut rx) = mpsc::channel(4);
        let idle = Duration::from_millis(200);
        let sender = tokio::spawn(async move {
            // Ten frames, 60 ms apart: 600 ms in all, never 200 ms idle.
            for i in 0..10 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let chunk = BodyChunk {
                    data: Bytes::from_static(b"x"),
                    last: i == 9,
                    truncated: false,
                };
                tx.send(chunk).await.unwrap();
            }
            tx
        });
        assert_eq!(
            collect_body(&mut rx, 100, idle).await,
            Body::Done(Bytes::from_static(b"xxxxxxxxxx"), BodyState::Complete)
        );
        let _tx = sender.await.unwrap();
        // Nothing for 200 ms: idle.
        assert_eq!(collect_body(&mut rx, 100, idle).await, Body::Idle);
    }
}
