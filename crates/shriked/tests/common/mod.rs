//! A scripted connector on `shrike-proto` and an in-process daemon, for the
//! integration tests (spec 11.1 "Integration", 11.2).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use shrike_core::pipeline::Report;
use shrike_core::{Action, Transaction};
use shrike_proto::{
    self as proto, Decoded, ErrorCode, Frame, FrameHeader, Headers, Hello, HttpVersion, Payload,
    ReqBody, ReqHeaders,
};
use shriked::{Daemon, DaemonConfig, Limits, Options, Registry, ReportSink};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// A fresh, empty directory with a short path (Unix socket paths are
/// limited to about 100 bytes).
pub fn testdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from("/tmp").join(format!(
        "sk-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Keeps the expected panics of the `noop` engine out of the test output.
pub fn quiet_injected_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let injected = info
                .payload()
                .downcast_ref::<&str>()
                .is_some_and(|m| m.contains("injected panic"));
            if !injected {
                default(info);
            }
        }));
    });
}

/// Records every finished transaction: its revision and action.
#[derive(Default)]
pub struct Recorder(pub Mutex<Vec<(u64, Action)>>);

impl ReportSink for Recorder {
    fn record(&self, _: &Transaction, report: &Report) {
        self.0
            .lock()
            .unwrap()
            .push((report.revision, report.outcome.action));
    }
}

/// Timeouts short enough for tests.
pub fn test_limits() -> Limits {
    Limits {
        hello_timeout: Duration::from_millis(300),
        frame_timeout: Duration::from_millis(300),
        max_connections: 256,
        drain_timeout: Duration::from_secs(2),
        body_wait: Duration::from_millis(300),
    }
}

pub struct TestDaemon {
    pub daemon: Option<Daemon>,
    pub dir: PathBuf,
    pub config: DaemonConfig,
    pub recorder: Arc<Recorder>,
}

impl TestDaemon {
    /// A daemon with `files` in its resources directory, no seeded
    /// defaults, the `noop` engine and short protocol timeouts.
    pub async fn start(files: &[(&str, &str)]) -> TestDaemon {
        Self::start_with(files, |_| {}).await
    }

    pub async fn start_with(
        files: &[(&str, &str)],
        tweak: impl FnOnce(&mut DaemonConfig),
    ) -> TestDaemon {
        let dir = testdir();
        let mut config = DaemonConfig::default();
        config.connector.socket = dir.join("s.sock");
        config.resources_dir = dir.join("resources");
        config.state_dir = dir.join("state");
        config.instance.name = "test".into();
        tweak(&mut config);
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        for (name, text) in files {
            std::fs::write(config.resources_dir.join(name), text).unwrap();
        }
        let recorder = Arc::new(Recorder::default());
        let options = Options {
            registry: Registry::builtin(),
            defaults: Vec::new(),
            sink: recorder.clone(),
            limits: test_limits(),
            ..Options::default()
        };
        let daemon = Daemon::start(&config, options).await.unwrap();
        TestDaemon {
            daemon: Some(daemon),
            dir,
            config,
            recorder,
        }
    }

    pub fn daemon(&self) -> &Daemon {
        self.daemon.as_ref().unwrap()
    }

    pub fn socket(&self) -> &Path {
        &self.config.connector.socket
    }

    pub fn write(&self, name: &str, text: &str) {
        std::fs::write(self.config.resources_dir.join(name), text).unwrap();
    }

    pub async fn connect(&self) -> Connector {
        let mut c = Connector::connect(self.socket()).await;
        let ack = c.hello(1).await;
        assert!(matches!(ack, In::HelloAck { version: 1, .. }), "{ack:?}");
        c
    }

    /// Waits until `n` finished transactions are fully accounted for: in
    /// the counters (`shrike_requests_total` over every action) and in the
    /// report sink ([`Recorder`]), at most 5 seconds.
    ///
    /// The daemon sends a transaction's verdict first and then records it,
    /// counters and sink (`conn.rs`), so bookkeeping never delays a verdict.
    /// A test that reads either as soon as its last verdict arrives can see
    /// the last transactions unrecorded (#287). Waiting for the totals keeps
    /// every exact assertion exact.
    pub async fn recorded(&self, n: u64) {
        let counted = || {
            let s = self.daemon().stats();
            ["allow", "block", "fail_open", "fail_closed"]
                .iter()
                .map(|a| s.requests(a))
                .sum::<u64>()
        };
        let sunk = || self.recorder.0.lock().unwrap().len() as u64;
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while counted() < n || sunk() < n {
            assert!(
                std::time::Instant::now() < until,
                "after 5 s: {} counted and {} reported of {n} transactions",
                counted(),
                sunk()
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            (counted(), sunk()),
            (n, n),
            "more transactions recorded than the test sent"
        );
    }

    pub async fn stop(mut self) {
        if let Some(d) = self.daemon.take() {
            d.stop().await;
        }
    }
}

/// A site with one policy, from YAML snippets.
pub fn policy_yaml(engines: &str, site_extra: &str) -> String {
    format!(
        "kind: Policy\nname: p\nengines:\n{engines}---\nkind: Site\nname: default\npolicy: p\n{site_extra}"
    )
}

/// An EngineConfig of kind `noop`.
pub fn noop_yaml(name: &str, spec: &str) -> String {
    format!("kind: EngineConfig\nname: {name}\nengine: noop\nspec: {spec}\n---\n")
}

/// A frame as the connector sees it, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum In {
    HelloAck {
        version: u16,
        instance: Vec<u8>,
        max_streams: u32,
    },
    Verdict {
        stream: u64,
        action: proto::Action,
        status: u16,
        id: [u8; 16],
        score: u8,
        reason: String,
        body_limit: u32,
    },
    Error {
        stream: u64,
        code: ErrorCode,
    },
    Pong {
        stream: u64,
        data: [u8; 8],
    },
    /// The daemon closed the connection.
    Closed,
    /// Nothing arrived in time.
    Timeout,
}

impl In {
    pub fn action(&self) -> proto::Action {
        match self {
            In::Verdict { action, .. } => *action,
            other => panic!("expected a verdict, got {other:?}"),
        }
    }
    pub fn stream(&self) -> u64 {
        match self {
            In::Verdict { stream, .. } | In::Error { stream, .. } | In::Pong { stream, .. } => {
                *stream
            }
            other => panic!("expected a stream frame, got {other:?}"),
        }
    }
}

/// The scripted connector.
pub struct Connector {
    pub io: UnixStream,
    buf: Vec<u8>,
}

pub fn encode(frame: &Frame<'_>) -> Vec<u8> {
    let mut buf = vec![0; frame.encoded_len().unwrap()];
    frame.encode(&mut buf).unwrap();
    buf
}

/// REQ_HEADERS for `GET /index.html` (or with a body) on `site`.
pub fn req_headers(stream: u64, site: &str, has_body: bool) -> Vec<u8> {
    req_headers_to(stream, site, has_body, b"/index.html?q=SECRET-MARKER")
}

/// [`req_headers`] with another request target.
pub fn req_headers_to(stream: u64, site: &str, has_body: bool, target: &[u8]) -> Vec<u8> {
    let pairs: [(&[u8], &[u8]); 2] = [(b"Host", b"example.com"), (b"User-Agent", b"test")];
    encode(&Frame {
        stream_id: stream,
        payload: Payload::ReqHeaders(ReqHeaders {
            no_body: !has_body,
            tls: false,
            site: site.as_bytes(),
            peer: Some("192.0.2.1:50000".parse().unwrap()),
            client: Some("198.51.100.7:50001".parse().unwrap()),
            server_port: 443,
            http_version: HttpVersion::Http11,
            method: if has_body { b"POST" } else { b"GET" },
            target,
            content_length: if has_body { None } else { Some(0) },
            headers: Headers::from_pairs(&pairs),
        }),
    })
}

pub fn req_body(stream: u64, data: &[u8], last: bool) -> Vec<u8> {
    encode(&Frame {
        stream_id: stream,
        payload: Payload::ReqBody(ReqBody {
            last,
            truncated: false,
            data,
        }),
    })
}

pub fn abort(stream: u64) -> Vec<u8> {
    encode(&Frame {
        stream_id: stream,
        payload: Payload::Abort,
    })
}

pub fn hello_frame(version: u16) -> Vec<u8> {
    encode(&Frame {
        stream_id: 0,
        payload: Payload::Hello(Hello {
            version,
            connector_kind: b"test",
            connector_version: b"0.0.0",
            server_version: b"none",
            pid: std::process::id(),
        }),
    })
}

/// A raw 16-byte header, unvalidated, for malformed frames.
pub fn raw_header(payload_len: u32, ty: u8, flags: u8, stream_id: u64) -> Vec<u8> {
    FrameHeader {
        payload_len,
        ty,
        flags,
        stream_id,
    }
    .encode()
    .to_vec()
}

impl Connector {
    pub async fn connect(path: &Path) -> Connector {
        Connector {
            io: UnixStream::connect(path).await.unwrap(),
            buf: Vec::new(),
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
    }

    /// Sends, ignoring a broken connection (the daemon may have closed it).
    pub async fn try_send(&mut self, bytes: &[u8]) -> bool {
        self.io.write_all(bytes).await.is_ok()
    }

    pub async fn hello(&mut self, version: u16) -> In {
        self.send(&hello_frame(version)).await;
        self.recv().await
    }

    /// The next frame, waiting at most 5 seconds.
    pub async fn recv(&mut self) -> In {
        self.recv_within(Duration::from_secs(5)).await
    }

    pub async fn recv_within(&mut self, wait: Duration) -> In {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match proto::decode(&self.buf).expect("daemon sent a malformed frame") {
                Decoded::Complete { frame, len } => {
                    let item = owned(frame);
                    self.buf.drain(..len);
                    return item;
                }
                Decoded::Incomplete { .. } => {}
            }
            let mut chunk = [0u8; 4096];
            match tokio::time::timeout_at(deadline, self.io.read(&mut chunk)).await {
                Err(_) => return In::Timeout,
                Ok(Ok(0)) | Ok(Err(_)) => return In::Closed,
                Ok(Ok(n)) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// Frames until the connection closes, waiting at most `wait` in all.
    pub async fn until_closed(&mut self, wait: Duration) -> Vec<In> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut out = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.recv_within(left).await {
                In::Closed => return out,
                In::Timeout => {
                    out.push(In::Timeout);
                    return out;
                }
                f => out.push(f),
            }
        }
    }

    /// Sends one GET and returns its verdict.
    pub async fn get(&mut self, stream: u64, site: &str) -> In {
        self.send(&req_headers(stream, site, false)).await;
        self.recv().await
    }

    /// Sends one GET of `target` and returns its verdict.
    pub async fn get_target(&mut self, stream: u64, site: &str, target: &[u8]) -> In {
        self.send(&req_headers_to(stream, site, false, target))
            .await;
        self.recv().await
    }

    /// Sends one request with `headers` (beside `Host`) and, if given, a
    /// body in one frame when the daemon asks for it; returns the verdict.
    pub async fn request(
        &mut self,
        stream: u64,
        site: &str,
        method: &[u8],
        target: &[u8],
        headers: &[(&[u8], &[u8])],
        body: Option<&[u8]>,
    ) -> In {
        let mut pairs: Vec<(&[u8], &[u8])> = vec![(b"Host", b"example.com")];
        pairs.extend_from_slice(headers);
        self.send(&encode(&Frame {
            stream_id: stream,
            payload: Payload::ReqHeaders(ReqHeaders {
                no_body: body.is_none(),
                tls: false,
                site: site.as_bytes(),
                peer: Some("192.0.2.1:50000".parse().unwrap()),
                client: Some("198.51.100.7:50001".parse().unwrap()),
                server_port: 443,
                http_version: HttpVersion::Http11,
                method,
                target,
                content_length: Some(body.map_or(0, |b| b.len() as u64)),
                headers: Headers::from_pairs(&pairs),
            }),
        }))
        .await;
        let first = self.recv().await;
        match (body, &first) {
            (
                Some(b),
                In::Verdict {
                    action: proto::Action::NeedBody,
                    ..
                },
            ) => {
                self.send(&req_body(stream, b, true)).await;
                self.recv().await
            }
            _ => first,
        }
    }
}

fn owned(frame: Frame<'_>) -> In {
    let stream = frame.stream_id;
    match frame.payload {
        Payload::HelloAck(a) => In::HelloAck {
            version: a.version,
            instance: a.instance_id.to_vec(),
            max_streams: a.max_streams,
        },
        Payload::Verdict(v) => In::Verdict {
            stream,
            action: v.action,
            status: v.status,
            id: v.id,
            score: v.score,
            reason: String::from_utf8_lossy(v.reason).into_owned(),
            body_limit: v.body_limit,
        },
        Payload::Error(e) => In::Error {
            stream,
            code: e.code,
        },
        Payload::Pong(data) => In::Pong { stream, data },
        other => panic!("unexpected frame from the daemon: {other:?}"),
    }
}
