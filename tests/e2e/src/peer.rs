//! A test peer: the daemon side of the connector protocol (spec 5), with
//! verdicts, delays and failures chosen per request.
//!
//! It stands in for `shriked` until W5 exists, and keeps being useful for
//! failures a real daemon does not produce on purpose (malformed frames,
//! half frames, silence).
//!
//! # Scripting a request
//!
//! The request header `x-shrike-test` says what the peer does with a
//! stream. Its value is a list of tokens separated by commas:
//!
//! | Token | Effect |
//! | --- | --- |
//! | `allow` | VERDICT ALLOW (the default). |
//! | `block` | VERDICT BLOCK, status 403 unless `status=` is given. |
//! | `action=N` | VERDICT with raw action N (3 is DECEIVE, others unknown). |
//! | `status=N` | Status for a blocking verdict; sent as is, even if invalid. |
//! | `score=N`, `reason=TEXT` | Score and reason of the verdict. |
//! | `body=N` | Answer NEED_BODY with limit N first; the final verdict follows the body. |
//! | `delay=MS` | Wait before the final answer. |
//! | `silent` | Never answer. |
//! | `error=N` | Answer ERROR with code N on the stream. |
//! | `error0=N` | Answer ERROR with code N on stream 0 (fatal for the connection). |
//! | `close` | Close the connection instead of answering. |
//! | `garbage` | Send a malformed frame header instead of answering. |
//! | `partial` | Send the first 10 bytes of a VERDICT and nothing more. |
//! | `ping` | Send a PING before the answer (the connector must PONG). |
//!
//! The request header `x-test-id` names the request for
//! [`Peer::request`].

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use shrike_proto::{Decoded, Frame, FrameHeader, HelloAck, Payload, decode, frame_type};

/// How the peer answers HELLO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    /// HELLO_ACK with version 1.
    Normal,
    /// No answer at all.
    Never,
    /// HELLO_ACK with this version.
    Version(u16),
    /// ERROR with this code on stream 0, then close.
    Error(u16),
}

/// Connection-level behaviour.
#[derive(Clone, Copy, Debug)]
pub struct PeerConfig {
    /// How to answer HELLO.
    pub ack: Ack,
    /// `max concurrent streams` in HELLO_ACK.
    pub max_streams: u32,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            ack: Ack::Normal,
            max_streams: 1024,
        }
    }
}

/// What the peer saw of one stream.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    /// Peer connection number (counted from 1 in accept order).
    pub conn: usize,
    /// Stream id.
    pub stream: u64,
    /// Site name.
    pub site: Vec<u8>,
    /// Socket peer address.
    pub peer: Option<SocketAddr>,
    /// Client address after real-IP processing.
    pub client: Option<SocketAddr>,
    /// Server port.
    pub server_port: u16,
    /// HTTP version (10, 11, 20, 30).
    pub http_version: u8,
    /// Method.
    pub method: Vec<u8>,
    /// Request target.
    pub target: Vec<u8>,
    /// Content length, `None` if unknown.
    pub content_length: Option<u64>,
    /// REQ_HEADERS "no body" flag.
    pub no_body: bool,
    /// REQ_HEADERS "TLS" flag.
    pub tls: bool,
    /// Headers in order.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Body bytes received.
    pub body: Vec<u8>,
    /// Number of REQ_BODY frames.
    pub body_frames: usize,
    /// A REQ_BODY with the "last" flag arrived.
    pub body_last: bool,
    /// The last REQ_BODY had the "truncated" flag.
    pub body_truncated: bool,
    /// ABORT arrived for the stream.
    pub aborted: bool,
    /// The transaction id the peer sent in its verdict, if any.
    pub verdict_id: Option<[u8; 16]>,
}

impl Seen {
    /// The first value of a header, by case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }

    /// The `x-test-id` header as text.
    pub fn test_id(&self) -> Option<String> {
        self.header("x-test-id")
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }
}

/// Everything the peer observed.
#[derive(Default, Debug)]
pub struct Observed {
    /// HELLO frames received.
    pub hellos: usize,
    /// PONG frames received.
    pub pongs: usize,
    /// Connections currently open.
    pub open: usize,
    /// Streams, in arrival order.
    pub streams: Vec<Seen>,
}

#[derive(Default)]
struct Shared {
    observed: Mutex<Observed>,
    changed: Condvar,
    config: Mutex<PeerConfig>,
    running: AtomicBool,
    conns: Mutex<Vec<UnixStream>>,
    accepted: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running test peer listening on a Unix socket.
pub struct Peer {
    path: PathBuf,
    shared: Arc<Shared>,
    acceptor: Option<thread::JoinHandle<()>>,
}

impl Peer {
    /// Starts listening at `path` (an existing file there is removed).
    pub fn start(path: &Path, config: PeerConfig) -> io::Result<Self> {
        let shared = Arc::new(Shared::default());
        *lock(&shared.config) = config;
        let mut p = Self {
            path: path.to_path_buf(),
            shared,
            acceptor: None,
        };
        p.listen()?;
        Ok(p)
    }

    fn listen(&mut self) -> io::Result<()> {
        let _ = std::fs::remove_file(&self.path);
        let listener = UnixListener::bind(&self.path)?;
        self.shared.running.store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        self.acceptor = Some(thread::spawn(move || accept_loop(&listener, &shared)));
        Ok(())
    }

    /// The socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Changes the connection-level behaviour for new connections.
    pub fn set_config(&self, config: PeerConfig) {
        *lock(&self.shared.config) = config;
    }

    /// Stops like a killed daemon: closes the listener and every connection
    /// at once, and removes the socket file.
    pub fn stop(&mut self) {
        self.shared.running.store(false, Ordering::SeqCst);
        // Wake the acceptor so it sees `running` is false.
        let _ = UnixStream::connect(&self.path);
        if let Some(h) = self.acceptor.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.path);
        for c in lock(&self.shared.conns).drain(..) {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Starts listening again after [`Peer::stop`].
    pub fn restart(&mut self) -> io::Result<()> {
        self.listen()
    }

    /// Waits until `cond` holds for what the peer observed, or `timeout`.
    pub fn wait_for(&self, timeout: Duration, cond: impl Fn(&Observed) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = lock(&self.shared.observed);
        loop {
            if cond(&g) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = self
                .shared
                .changed
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Runs `f` on what the peer observed.
    pub fn observed<T>(&self, f: impl FnOnce(&Observed) -> T) -> T {
        f(&lock(&self.shared.observed))
    }

    /// The stream whose `x-test-id` is `id`, if it arrived.
    pub fn request(&self, id: &str) -> Option<Seen> {
        self.observed(|o| {
            o.streams
                .iter()
                .find(|s| s.test_id().as_deref() == Some(id))
                .cloned()
        })
    }

    /// Waits for the stream whose `x-test-id` is `id`, then for `cond` on it.
    pub fn wait_request(
        &self,
        id: &str,
        timeout: Duration,
        cond: impl Fn(&Seen) -> bool,
    ) -> Option<Seen> {
        let matches = |s: &Seen| s.test_id().as_deref() == Some(id) && cond(s);
        if !self.wait_for(timeout, |o| o.streams.iter().any(matches)) {
            return None;
        }
        self.observed(|o| o.streams.iter().find(|s| matches(s)).cloned())
    }

    /// Number of streams seen.
    pub fn stream_count(&self) -> usize {
        self.observed(|o| o.streams.len())
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: &UnixListener, shared: &Arc<Shared>) {
    for stream in listener.incoming() {
        if !shared.running.load(Ordering::SeqCst) {
            return;
        }
        let Ok(stream) = stream else { continue };
        let n = shared.accepted.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(c) = stream.try_clone() {
            lock(&shared.conns).push(c);
        }
        let shared = Arc::clone(shared);
        thread::spawn(move || {
            {
                lock(&shared.observed).open += 1;
            }
            let _ = serve(stream, n, &shared);
            lock(&shared.observed).open -= 1;
            shared.changed.notify_all();
        });
    }
}

/// What to do with one stream, from its `x-shrike-test` header.
#[derive(Clone, Debug)]
struct Script {
    action: u8,
    status: u16,
    score: u8,
    reason: Vec<u8>,
    body: Option<u32>,
    delay: Duration,
    answer: Answer,
    ping: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Verdict,
    Silent,
    Error(u16),
    Error0(u16),
    Close,
    Garbage,
    Partial,
}

impl Script {
    fn parse(value: Option<&[u8]>) -> Self {
        let mut s = Self {
            action: 0,
            status: 0,
            score: 0,
            reason: b"test".to_vec(),
            body: None,
            delay: Duration::ZERO,
            answer: Answer::Verdict,
            ping: false,
        };
        let text = value.map(String::from_utf8_lossy).unwrap_or_default();
        for tok in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let (k, v) = tok.split_once('=').unwrap_or((tok, ""));
            let num = || v.parse::<u64>().unwrap_or(0);
            match k {
                "allow" => s.action = 0,
                "block" => {
                    s.action = 1;
                    if s.status == 0 {
                        s.status = 403;
                    }
                }
                "action" => s.action = u8::try_from(num()).unwrap_or(0),
                "status" => s.status = u16::try_from(num()).unwrap_or(0),
                "score" => s.score = u8::try_from(num()).unwrap_or(0),
                "reason" => s.reason = v.as_bytes().to_vec(),
                "body" => s.body = Some(u32::try_from(num()).unwrap_or(0)),
                "delay" => s.delay = Duration::from_millis(num()),
                "silent" => s.answer = Answer::Silent,
                "error" => s.answer = Answer::Error(u16::try_from(num()).unwrap_or(0)),
                "error0" => s.answer = Answer::Error0(u16::try_from(num()).unwrap_or(0)),
                "close" => s.answer = Answer::Close,
                "garbage" => s.answer = Answer::Garbage,
                "partial" => s.answer = Answer::Partial,
                "ping" => s.ping = true,
                _ => {}
            }
        }
        s
    }
}

/// A VERDICT frame built by hand, so that tests can send values the codec's
/// encoder refuses (an invalid BLOCK status).
fn verdict_bytes(
    stream: u64,
    action: u8,
    status: u16,
    id: &[u8; 16],
    score: u8,
    reason: &[u8],
    body_limit: u32,
) -> Vec<u8> {
    let reason = reason.get(..usize::from(u16::MAX)).unwrap_or(reason);
    let mut payload = vec![action];
    payload.extend_from_slice(&status.to_le_bytes());
    payload.extend_from_slice(id);
    payload.push(score);
    payload.extend_from_slice(&u16::try_from(reason.len()).unwrap_or(0).to_le_bytes());
    payload.extend_from_slice(reason);
    payload.extend_from_slice(&body_limit.to_le_bytes());
    let hdr = FrameHeader {
        payload_len: u32::try_from(payload.len()).unwrap_or(0),
        ty: frame_type::VERDICT,
        flags: 0,
        stream_id: stream,
    };
    let mut out = hdr.encode().to_vec();
    out.extend_from_slice(&payload);
    out
}

fn encode(frame: &Frame<'_>) -> Vec<u8> {
    let len = frame.encoded_len().unwrap_or(0);
    let mut buf = vec![0; len];
    if frame.encode(&mut buf).is_err() {
        buf.clear();
    }
    buf
}

fn error_bytes(stream: u64, code: u16) -> Vec<u8> {
    encode(&Frame {
        stream_id: stream,
        payload: Payload::Error(shrike_proto::ErrorFrame {
            code: shrike_proto::ErrorCode(code),
            message: b"test peer",
        }),
    })
}

/// A transaction id the peer sends: recognisable, unique per connection
/// and stream.
pub fn transaction_id(conn: usize, stream: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[0] = 0x01;
    id[1] = 0x8f;
    id[4..8].copy_from_slice(&u32::try_from(conn).unwrap_or(0).to_be_bytes());
    id[8..].copy_from_slice(&stream.to_be_bytes());
    id
}

type Writer = Arc<Mutex<UnixStream>>;

fn send(w: &Writer, bytes: &[u8]) {
    let _ = lock(w).write_all(bytes);
}

fn serve(mut stream: UnixStream, conn: usize, shared: &Arc<Shared>) -> io::Result<()> {
    let writer: Writer = Arc::new(Mutex::new(stream.try_clone()?));
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 64 * 1024];
    let mut scripts: HashMap<u64, Script> = HashMap::new();
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
        let mut pos = 0;
        loop {
            let unread = buf.get(pos..).unwrap_or(&[]);
            let (frame, len) = match decode(unread) {
                Ok(Decoded::Complete { frame, len }) => (frame, len),
                Ok(Decoded::Incomplete { .. }) => break,
                Err(e) => {
                    // The connector sent a malformed frame: a real daemon
                    // closes the connection (spec 11.2 case 9).
                    eprintln!("test peer: malformed frame from connector: {e}");
                    return Ok(());
                }
            };
            pos += len;
            if !handle(&frame, conn, shared, &writer, &mut scripts, &stream) {
                return Ok(());
            }
        }
        buf.drain(..pos);
    }
}

/// Handles one frame; false closes the connection.
fn handle(
    frame: &Frame<'_>,
    conn: usize,
    shared: &Arc<Shared>,
    writer: &Writer,
    scripts: &mut HashMap<u64, Script>,
    stream: &UnixStream,
) -> bool {
    let sid = frame.stream_id;
    match frame.payload {
        Payload::Hello(_) => {
            lock(&shared.observed).hellos += 1;
            shared.changed.notify_all();
            let cfg = *lock(&shared.config);
            match cfg.ack {
                Ack::Normal | Ack::Version(_) => {
                    let version = if let Ack::Version(v) = cfg.ack { v } else { 1 };
                    send(
                        writer,
                        &encode(&Frame {
                            stream_id: 0,
                            payload: Payload::HelloAck(HelloAck {
                                version,
                                daemon_version: b"test-peer",
                                instance_id: b"test",
                                max_streams: cfg.max_streams,
                            }),
                        }),
                    );
                }
                Ack::Never => {}
                Ack::Error(code) => {
                    send(writer, &error_bytes(0, code));
                    return false;
                }
            }
        }
        Payload::ReqHeaders(h) => {
            let script = Script::parse(
                h.headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(b"x-shrike-test"))
                    .map(|(_, v)| v),
            );
            let seen = Seen {
                conn,
                stream: sid,
                site: h.site.to_vec(),
                peer: h.peer,
                client: h.client,
                server_port: h.server_port,
                http_version: h.http_version.to_u8(),
                method: h.method.to_vec(),
                target: h.target.to_vec(),
                content_length: h.content_length,
                no_body: h.no_body,
                tls: h.tls,
                headers: h
                    .headers
                    .iter()
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect(),
                ..Seen::default()
            };
            lock(&shared.observed).streams.push(seen);
            shared.changed.notify_all();
            if script.ping {
                send(
                    writer,
                    &encode(&Frame {
                        stream_id: 0,
                        payload: Payload::Ping(*b"testping"),
                    }),
                );
            }
            if let Some(limit) = script.body
                && script.answer == Answer::Verdict
            {
                send(
                    writer,
                    &verdict_bytes(sid, 2, 0, &transaction_id(conn, sid), 0, b"", limit),
                );
                scripts.insert(sid, script);
                return true;
            }
            return answer(&script, conn, sid, shared, writer, stream);
        }
        Payload::ReqBody(b) => {
            {
                let mut o = lock(&shared.observed);
                if let Some(s) = o
                    .streams
                    .iter_mut()
                    .rev()
                    .find(|s| s.conn == conn && s.stream == sid)
                {
                    s.body.extend_from_slice(b.data);
                    s.body_frames += 1;
                    s.body_last = b.last;
                    s.body_truncated = b.truncated;
                }
            }
            shared.changed.notify_all();
            if b.last
                && let Some(script) = scripts.remove(&sid)
            {
                return answer(&script, conn, sid, shared, writer, stream);
            }
        }
        Payload::Abort => {
            scripts.remove(&sid);
            {
                let mut o = lock(&shared.observed);
                if let Some(s) = o
                    .streams
                    .iter_mut()
                    .rev()
                    .find(|s| s.conn == conn && s.stream == sid)
                {
                    s.aborted = true;
                }
            }
            shared.changed.notify_all();
        }
        Payload::Pong(_) => {
            lock(&shared.observed).pongs += 1;
            shared.changed.notify_all();
        }
        _ => {}
    }
    true
}

/// Sends the final answer for a stream, after its delay.
fn answer(
    script: &Script,
    conn: usize,
    sid: u64,
    shared: &Arc<Shared>,
    writer: &Writer,
    stream: &UnixStream,
) -> bool {
    let id = transaction_id(conn, sid);
    let bytes = match script.answer {
        Answer::Silent => return true,
        Answer::Close => {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return false;
        }
        Answer::Verdict => {
            let mut o = lock(&shared.observed);
            if let Some(s) = o
                .streams
                .iter_mut()
                .rev()
                .find(|s| s.conn == conn && s.stream == sid)
            {
                s.verdict_id = Some(id);
            }
            verdict_bytes(
                sid,
                script.action,
                script.status,
                &id,
                script.score,
                &script.reason,
                0,
            )
        }
        Answer::Error(code) => error_bytes(sid, code),
        Answer::Error0(code) => error_bytes(0, code),
        // Reserved bytes set: a malformed header.
        Answer::Garbage => vec![0xff; 16],
        Answer::Partial => verdict_bytes(sid, 0, 0, &id, 0, b"", 0)
            .get(..10)
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
    };
    if script.delay.is_zero() {
        send(writer, &bytes);
    } else {
        let w = Arc::clone(writer);
        let delay = script.delay;
        thread::spawn(move || {
            thread::sleep(delay);
            send(&w, &bytes);
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use shrike_proto::{Address, Headers, Hello, HttpVersion, ReqHeaders, Verdict, decode_frame};

    fn tmp_socket(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("shrike-peer-{}-{name}.sock", std::process::id()))
    }

    fn hello() -> Vec<u8> {
        encode(&Frame {
            stream_id: 0,
            payload: Payload::Hello(Hello {
                version: 1,
                connector_kind: b"test",
                connector_version: b"0",
                server_version: b"0",
                pid: 1,
            }),
        })
    }

    fn req(stream: u64, script: &[u8]) -> Vec<u8> {
        let pairs: [(&[u8], &[u8]); 2] = [(b"x-shrike-test", script), (b"x-test-id", b"t")];
        let peer: Address = None;
        encode(&Frame {
            stream_id: stream,
            payload: Payload::ReqHeaders(ReqHeaders {
                no_body: true,
                tls: false,
                site: b"default",
                peer,
                client: None,
                server_port: 80,
                http_version: HttpVersion::Http11,
                method: b"GET",
                target: b"/",
                content_length: None,
                headers: Headers::from_pairs(&pairs),
            }),
        })
    }

    fn read_frame(s: &mut UnixStream) -> Vec<u8> {
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr).expect("header");
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let mut out = hdr.to_vec();
        out.resize(16 + len, 0);
        s.read_exact(&mut out[16..]).expect("payload");
        out
    }

    fn verdict_of(bytes: &[u8]) -> (u64, u8, u16, u32) {
        let (f, _) = decode_frame(bytes).expect("frame");
        let Payload::Verdict(Verdict {
            action,
            status,
            body_limit,
            ..
        }) = f.payload
        else {
            panic!("not a verdict: {f:?}");
        };
        (f.stream_id, action.to_u8(), status, body_limit)
    }

    #[test]
    fn scripted_verdicts() {
        let path = tmp_socket("verdicts");
        let peer = Peer::start(&path, PeerConfig::default()).expect("peer");
        let mut s = UnixStream::connect(&path).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s.write_all(&hello()).expect("hello");
        let ack = read_frame(&mut s);
        assert!(matches!(
            decode_frame(&ack).expect("ack").0.payload,
            Payload::HelloAck(_)
        ));

        s.write_all(&req(1, b"block,status=451")).expect("req");
        assert_eq!(verdict_of(&read_frame(&mut s)), (1, 1, 451, 0));
        // An invalid status is sent as is (the codec's encoder refuses it).
        s.write_all(&req(2, b"block,status=200")).expect("req");
        assert_eq!(verdict_of(&read_frame(&mut s)), (2, 1, 200, 0));
        s.write_all(&req(3, b"body=1000,block")).expect("req");
        assert_eq!(verdict_of(&read_frame(&mut s)), (3, 2, 0, 1000));
        let body = FrameHeader {
            payload_len: 3,
            ty: frame_type::REQ_BODY,
            flags: shrike_proto::flags::LAST,
            stream_id: 3,
        };
        let mut b = body.encode().to_vec();
        b.extend_from_slice(b"abc");
        s.write_all(&b).expect("body");
        assert_eq!(verdict_of(&read_frame(&mut s)), (3, 1, 403, 0));
        let seen = peer.wait_request("t", Duration::from_secs(1), |s| {
            s.stream == 3 && s.body_last
        });
        assert_eq!(seen.expect("seen").body, b"abc");

        s.write_all(&req(4, b"error=3")).expect("req");
        let (f, _) = decode_frame(&read_frame(&mut s))
            .map(|(f, l)| (format!("{f:?}"), l))
            .expect("frame");
        assert!(f.contains("ErrorCode(3)"), "{f}");
    }

    #[test]
    fn delay_and_stop() {
        let path = tmp_socket("delay");
        let mut peer = Peer::start(&path, PeerConfig::default()).expect("peer");
        let mut s = UnixStream::connect(&path).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s.write_all(&hello()).expect("hello");
        let _ = read_frame(&mut s);
        let t = Instant::now();
        s.write_all(&req(1, b"delay=200")).expect("req");
        assert_eq!(verdict_of(&read_frame(&mut s)), (1, 0, 0, 0));
        assert!(t.elapsed() >= Duration::from_millis(200));
        peer.stop();
        let mut one = [0u8; 1];
        assert_eq!(
            s.read(&mut one).unwrap_or(0),
            0,
            "connection closed by stop"
        );
        assert!(UnixStream::connect(&path).is_err());
        peer.restart().expect("restart");
        assert!(UnixStream::connect(&path).is_ok());
    }

    #[test]
    fn transaction_ids_are_distinct() {
        assert_ne!(transaction_id(1, 1), transaction_id(1, 2));
        assert_ne!(transaction_id(1, 1), transaction_id(2, 1));
    }
}
