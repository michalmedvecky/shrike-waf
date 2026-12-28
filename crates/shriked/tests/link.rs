//! The control plane link (C10) against a stub control plane: enrolment,
//! the link, and the failure cases of C10 principle 1, each while the
//! daemon keeps serving verdicts.

mod common;
#[allow(dead_code)]
mod contract;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{In, noop_yaml, policy_yaml, test_limits, testdir};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use shriked::config::ControlPlane;
use shriked::link::Timings;
use shriked::{Daemon, DaemonConfig, Options, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};

const ID: &str = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";
const TOKEN: &str = "shrk_enrol_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A test CA and a server configuration whose certificate it signed, for
/// `localhost` and `127.0.0.1`.
struct Pki {
    ca_pem: String,
    server: Arc<rustls::ServerConfig>,
}

fn pki() -> Pki {
    pki_with(&["localhost", "127.0.0.1"], &rustls::version::TLS13)
}

/// A test CA and a server certificate for `names`, served with `version`
/// only.
fn pki_with(names: &[&str], version: &'static rustls::SupportedProtocolVersion) -> Pki {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "shrike test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let params = CertificateParams::new(names).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        server: Arc::new(server),
    }
}

/// What the stub answers to `POST /v1/enrol`.
#[derive(Debug, Clone)]
enum EnrolReply {
    Created,
    Status(u16, &'static str, Option<u64>),
}

/// What the stub does on `GET /v1/link`.
#[derive(Debug, Clone)]
enum LinkReply {
    /// Upgrade and run the script.
    Up(Script),
    /// Refuse with a status, `Retry-After` and a body.
    Refuse(u16, Option<u64>, &'static str),
    /// Read the request, then send nothing.
    Silent,
    /// Send the `101` head one byte every 50 ms.
    Drip,
}

#[derive(Debug, Clone, Copy)]
enum Script {
    /// `hello_ack`, then read and record.
    Normal,
    /// `hello_ack`, then a `config_offer`, then read.
    Offer,
    /// `hello_ack`, then close with this code.
    CloseAfterAck(u16),
    /// Never answer `hello`.
    NoAck,
    /// `hello_ack`, then stop reading (pings unanswered).
    Deaf,
    /// `hello_ack`, then one message of each size, back to back, then
    /// read.
    Big(&'static [usize]),
}

#[derive(Debug, Clone)]
struct Req {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Default)]
struct Seen {
    requests: Vec<(Instant, Req)>,
    /// Messages the daemon sent, as JSON.
    messages: Vec<Value>,
    /// Close codes the daemon sent.
    closes: Vec<u16>,
}

#[derive(Default)]
struct Replies {
    enrol: VecDeque<EnrolReply>,
    link: VecDeque<LinkReply>,
}

#[derive(Clone)]
struct Stub {
    addr: SocketAddr,
    script: Arc<Mutex<Replies>>,
    seen: Arc<Mutex<Seen>>,
}

impl Stub {
    async fn start(pki: &Pki) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = Stub {
            addr: listener.local_addr().unwrap(),
            script: Arc::default(),
            seen: Arc::default(),
        };
        let acceptor = TlsAcceptor::from(Arc::clone(&pki.server));
        let s = stub.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, s) = (acceptor.clone(), s.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        s.serve(tls).await;
                    }
                });
            }
        });
        stub
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn enrol(&self, r: EnrolReply) {
        self.script.lock().unwrap().enrol.push_back(r);
    }

    fn link(&self, r: LinkReply) {
        self.script.lock().unwrap().link.push_back(r);
    }

    fn requests(&self, path: &str) -> Vec<(Instant, Req)> {
        self.seen
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(_, r)| r.path == path)
            .cloned()
            .collect()
    }

    fn messages(&self, typ: &str) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap()
            .messages
            .iter()
            .filter(|m| m["type"] == typ)
            .cloned()
            .collect()
    }

    fn closes(&self) -> Vec<u16> {
        self.seen.lock().unwrap().closes.clone()
    }

    async fn serve(&self, mut tls: tokio_rustls::server::TlsStream<TcpStream>) {
        let Some(req) = read_request(&mut tls).await else {
            return;
        };
        self.seen
            .lock()
            .unwrap()
            .requests
            .push((Instant::now(), req.clone()));
        match req.path.as_str() {
            "/v1/enrol" => {
                let reply = self
                    .script
                    .lock()
                    .unwrap()
                    .enrol
                    .pop_front()
                    .unwrap_or(EnrolReply::Created);
                let (status, body, retry) = match reply {
                    EnrolReply::Created => (201, json!({"instance_id": ID}).to_string(), None),
                    EnrolReply::Status(s, b, r) => (s, b.to_owned(), r),
                };
                respond(&mut tls, status, retry, &body).await;
            }
            "/v1/link" => {
                let reply = self
                    .script
                    .lock()
                    .unwrap()
                    .link
                    .pop_front()
                    .unwrap_or(LinkReply::Up(Script::Normal));
                match reply {
                    LinkReply::Refuse(status, retry, body) => {
                        respond(&mut tls, status, retry, body).await;
                    }
                    LinkReply::Silent => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    LinkReply::Drip => {
                        for b in b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" {
                            if tls.write_all(&[*b]).await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    LinkReply::Up(script) => {
                        let key = req.header("sec-websocket-key").unwrap_or("");
                        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                            key.as_bytes(),
                        );
                        let head = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: shrike-link.1\r\n\r\n"
                        );
                        tls.write_all(head.as_bytes()).await.unwrap();
                        let ws = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
                        self.run(ws, script).await;
                    }
                }
            }
            _ => respond(&mut tls, 404, None, "{}").await,
        }
    }

    async fn run<S>(&self, mut ws: WebSocketStream<S>, script: Script)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // hello
        let Some(hello) = self.next(&mut ws).await else {
            return;
        };
        if matches!(script, Script::NoAck) {
            while self.next(&mut ws).await.is_some() {}
            return;
        }
        let ack = json!({"type": "hello_ack", "id": "01JF8Z3W5V9Q4H2N6M7K8P0R1T", "reply_to": hello["id"],
            "body": {"instance_id": ID, "capabilities": ["config"], "events_cursor": null, "time": "2026-12-28T10:00:00.000Z"}});
        ws.send(Message::text(ack.to_string())).await.unwrap();
        match script {
            Script::Offer => {
                let offer = json!({"type": "config_offer", "id": "01JF8Z3W5V9Q4H2N6M7K8P0R1V", "reply_to": null,
                    "body": {"digest": format!("sha256:{}", "a".repeat(64)), "size_bytes": 10, "config_sets": []}});
                ws.send(Message::text(offer.to_string())).await.unwrap();
            }
            Script::CloseAfterAck(code) => {
                let _ = ws
                    .close(Some(CloseFrame {
                        code: CloseCode::from(code),
                        reason: "stub says\nso".into(),
                    }))
                    .await;
            }
            Script::Deaf => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                return;
            }
            Script::Big(sizes) => {
                for &size in sizes {
                    let _ = ws.send(Message::text(padded(size))).await;
                }
            }
            Script::Normal | Script::NoAck => {}
        }
        while self.next(&mut ws).await.is_some() {}
    }

    /// The next text message, recorded; close codes are recorded too.
    async fn next<S>(&self, ws: &mut WebSocketStream<S>) -> Option<Value>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        loop {
            match ws.next().await? {
                Ok(Message::Text(t)) => {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    self.seen.lock().unwrap().messages.push(v.clone());
                    return Some(v);
                }
                Ok(Message::Close(f)) => {
                    let code = f.map_or(1005, |f| u16::from(f.code));
                    self.seen.lock().unwrap().closes.push(code);
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}

/// An envelope of an unknown type, exactly `size` bytes long.
fn padded(size: usize) -> String {
    let head =
        r#"{"type":"x_pad","id":"01JF8Z3W5V9Q4H2N6M7K8P0R1W","reply_to":null,"body":{"pad":""#;
    let tail = r#""}}"#;
    let pad = "a".repeat(size - head.len() - tail.len());
    let text = format!("{head}{pad}{tail}");
    assert_eq!(text.len(), size);
    text
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<Req> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let text = String::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.ok()?;
    Some(Req {
        method,
        path,
        headers,
        body,
    })
}

async fn respond<S: tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    status: u16,
    retry: Option<u64>,
    body: &str,
) {
    let retry = retry.map_or(String::new(), |r| format!("Retry-After: {r}\r\n"));
    let location = if (300..400).contains(&status) {
        "Location: https://elsewhere.example/v1/link\r\n"
    } else {
        ""
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{retry}{location}Connection: close\r\n\r\n",
        body.len()
    );
    // One write, as a real server sends a small answer: the WebSocket
    // client keeps only the body bytes that came with the head.
    let _ = s.write_all(format!("{head}{body}").as_bytes()).await;
    let _ = s.shutdown().await;
}

fn timings() -> Timings {
    Timings {
        connect: Duration::from_secs(2),
        hello_ack: Duration::from_millis(500),
        ping: Duration::from_millis(100),
        silence: Duration::from_millis(400),
        status_min: Duration::from_millis(50),
        status_max: Duration::from_millis(300),
        first_window: Duration::ZERO,
        wide_window: Duration::from_millis(200),
        cap: Duration::from_millis(300),
        base: Duration::from_millis(20),
        hourly: Duration::from_secs(60),
        close_wait: Duration::from_millis(300),
        no_progress: Duration::from_secs(2),
        free_space_min: 0,
    }
}

/// Checks a `Status` with `control_plane` against C3, as the admin API
/// would serve it.
fn check_status(status: &Value) {
    let resp = contract::Resp {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(status).unwrap(),
    };
    contract::Contract::load().check("GET", "/v1/status", &resp);
}

/// A daemon with one Site served by the `noop` engine and a
/// `control_plane` block.
struct Node {
    daemon: Option<Daemon>,
    config: DaemonConfig,
}

fn write_private(path: &Path, text: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Node {
    fn config(
        url: &str,
        ca_pem: &str,
        tweak: impl FnOnce(&mut ControlPlane, &Path),
    ) -> DaemonConfig {
        let dir = testdir();
        let mut config = DaemonConfig::default();
        config.connector.socket = dir.join("s.sock");
        config.resources_dir = dir.join("resources");
        config.state_dir = dir.join("state");
        config.instance.name = "web-01".into();
        config.instance.labels.insert("env".into(), "test".into());
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        std::fs::write(
            config.resources_dir.join("a.yaml"),
            noop_yaml("e", "{}") + &policy_yaml("  - {config: e, mode: block}\n", ""),
        )
        .unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, ca_pem).unwrap();
        let token = dir.join("enrolment-token");
        write_private(&token, &format!("{TOKEN}\n"), 0o600);
        let mut cp = ControlPlane {
            url: shriked::config::CpUrl::parse(url).unwrap(),
            enrolment_token_file: token,
            ca_file: Some(ca),
            proxy: None,
        };
        tweak(&mut cp, &dir);
        config.control_plane = Some(cp);
        config
    }

    async fn start(config: DaemonConfig) -> Node {
        Node::start_with(config, timings()).await
    }

    async fn start_with(config: DaemonConfig, link: Timings) -> Node {
        let options = Options {
            registry: Registry::builtin(),
            defaults: Vec::new(),
            limits: test_limits(),
            link,
            ..Options::default()
        };
        let daemon = Daemon::start(&config, options).await.unwrap();
        Node {
            daemon: Some(daemon),
            config,
        }
    }

    fn status(&self) -> Value {
        self.daemon.as_ref().unwrap().link().unwrap().to_json()
    }

    async fn until(&self, what: &str, wait: Duration, f: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + wait;
        loop {
            let s = self.status();
            if f(&s) {
                return s;
            }
            assert!(Instant::now() < end, "{what}: {s}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn until_state(&self, state: &str) -> Value {
        self.until(state, Duration::from_secs(5), |s| s["state"] == state)
            .await
    }

    /// One request through the connector protocol gets a verdict.
    async fn serves(&self) {
        let mut c = common::Connector::connect(&self.config.connector.socket).await;
        c.hello(1).await;
        let v = c.get(1, "default").await;
        assert!(matches!(v, In::Verdict { .. }), "{v:?}");
    }

    fn credential(&self) -> Value {
        let p = self.config.state_dir.join("control-plane/credential.json");
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    async fn stop(mut self) {
        if let Some(d) = self.daemon.take() {
            d.stop().await;
        }
    }
}

async fn until<T>(what: &str, wait: Duration, f: impl Fn() -> Option<T>) -> T {
    let end = Instant::now() + wait;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrols_links_reports_and_relinks_after_restart() {
    use std::os::unix::fs::PermissionsExt;
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::Offer));
    let config = Node::config(&stub.url(), &pki.ca_pem, |_, _| {});
    let node = Node::start(config.clone()).await;
    let s = node.until_state("connected").await;
    assert_eq!(s["instance_id"], ID);
    assert_eq!(s["url"], stub.url());
    assert!(s["delivery"].is_null());
    assert_eq!(s["events_pending"], 0);
    assert!(s["last_error"].is_null(), "{s}");

    // Enrolment: the token as bearer, EnrolRequest.
    let enrol = stub.requests("/v1/enrol");
    assert_eq!(enrol.len(), 1);
    let enrol = &enrol[0].1;
    assert_eq!(enrol.method, "POST");
    assert_eq!(
        enrol.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(enrol.header("content-type"), Some("application/json"));
    let body: Value = serde_json::from_slice(&enrol.body).unwrap();
    let secret = body["secret"].as_str().unwrap().to_owned();
    assert_eq!(secret.len(), 43);
    assert_eq!(body["name"], "web-01");
    assert_eq!(body["labels"], json!({"env": "test"}));
    let keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["commit", "labels", "name", "secret", "version"]);

    // The credential: 0700 directory, 0600 file, pending cleared.
    let dir = config.state_dir.join("control-plane");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("credential.json")), 0o600);
    let cred = node.credential();
    assert_eq!(cred["instance_id"], ID);
    assert_eq!(cred["secret"], secret.as_str());
    assert!(cred["pending"].is_null());
    assert!(cred["enrolled_at"].is_string());

    // The upgrade: credential as bearer, subprotocol, no Origin.
    let link = &stub.requests("/v1/link")[0].1;
    assert_eq!(link.method, "GET");
    assert_eq!(
        link.header("authorization"),
        Some(format!("Bearer {ID}.{secret}").as_str())
    );
    assert_eq!(link.header("sec-websocket-protocol"), Some("shrike-link.1"));
    assert_eq!(link.header("origin"), None);
    assert_eq!(link.header("sec-websocket-extensions"), None);

    // hello first, with the capabilities implemented.
    let first = stub.seen.lock().unwrap().messages[0].clone();
    assert_eq!(first["type"], "hello");
    let hello = &first["body"];
    assert_eq!(hello["instance_id"], ID);
    assert_eq!(hello["name"], "web-01");
    assert_eq!(hello["capabilities"], json!(["config"]));
    assert_eq!(hello["revision"], 1);
    assert!(hello["delivery"].is_null());
    assert!(first["reply_to"].is_null());

    // An offer of a bundle the stub does not serve fails (404); the
    // delivery tests (tests/delivery.rs) cover the rest.
    let result = until("config_result", Duration::from_secs(3), || {
        stub.messages("config_result").into_iter().next()
    })
    .await;
    assert_eq!(result["reply_to"], "01JF8Z3W5V9Q4H2N6M7K8P0R1V");
    assert_eq!(result["body"]["outcome"], "failed");
    assert_eq!(result["body"]["revision"], 1);

    // status, with control_plane, and periodically (at least every
    // status_max), not more often than status_min.
    let status = until("two status messages", Duration::from_secs(3), || {
        let s = stub.messages("status");
        (s.len() >= 2).then_some(s)
    })
    .await;
    let body = &status[0]["body"];
    assert!(body["time"].is_string());
    assert_eq!(body["status"]["control_plane"]["state"], "connected");
    assert_eq!(body["status"]["instance"]["name"], "web-01");
    assert_eq!(body["status"]["revision"], 1);
    check_status(&body["status"]);

    // Metrics and last contact.
    let shared = node.daemon.as_ref().unwrap().link().unwrap().clone();
    assert_eq!(shared.connects("ok"), 1);
    let mut enc = shrike_api::metrics::Encoder::new();
    shared.metrics(&mut enc);
    let text = enc.finish();
    assert!(text.contains("shrike_control_plane_connected 1"), "{text}");
    assert!(
        text.contains("shrike_control_plane_connects_total{result=\"ok\"} 1"),
        "{text}"
    );
    assert!(
        !text.contains("shrike_control_plane_last_contact_timestamp_seconds 0\n"),
        "{text}"
    );
    node.until("last contact", Duration::from_secs(2), |s| {
        s["last_contact_at"].is_string()
    })
    .await;
    node.serves().await;

    // A stop closes with 1001.
    node.stop().await;
    until("close 1001", Duration::from_secs(2), || {
        stub.closes().contains(&1001).then_some(())
    })
    .await;

    // A restart links with the stored credential: no enrolment.
    let node = Node::start(config).await;
    node.until_state("connected").await;
    assert_eq!(stub.requests("/v1/enrol").len(), 1);
    assert_eq!(stub.requests("/v1/link").len(), 2);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_down_keeps_enrolling_and_serving() {
    let pki = pki();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", closed.local_addr().unwrap().port());
    drop(closed);
    let node = Node::start(Node::config(&url, &pki.ca_pem, |_, _| {})).await;
    let s = node
        .until("network error", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    assert_eq!(s["state"], "enrolling");
    assert!(s["instance_id"].is_null());
    // The pending secret is on disk before any answer.
    let cred = node.credential();
    assert_eq!(cred["pending"]["secret"].as_str().unwrap().len(), 43);
    assert!(cred["instance_id"].is_null());
    for _ in 0..3 {
        node.serves().await;
    }
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolment_retries_with_the_same_secret() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.enrol(EnrolReply::Status(500, r#"{"detail":"store down"}"#, None));
    stub.enrol(EnrolReply::Status(429, r#"{"detail":"slow"}"#, Some(1)));
    let node = Node::start(Node::config(&stub.url(), &pki.ca_pem, |_, _| {})).await;
    let s = node
        .until("rate limited", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "rate_limited"
        })
        .await;
    assert_eq!(s["state"], "enrolling");
    node.until_state("connected").await;
    let enrols = stub.requests("/v1/enrol");
    assert_eq!(enrols.len(), 3);
    let secret = |r: &Req| serde_json::from_slice::<Value>(&r.body).unwrap()["secret"].clone();
    assert_eq!(secret(&enrols[0].1), secret(&enrols[1].1));
    assert_eq!(secret(&enrols[1].1), secret(&enrols[2].1));
    // Retry-After: 1 was honoured.
    assert!(enrols[2].0 - enrols[1].0 >= Duration::from_secs(1));
    // The last error stays until a newer one.
    assert_eq!(node.status()["last_error"]["code"], "rate_limited");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_enrolment_waits_for_a_restart() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.enrol(EnrolReply::Status(
        401,
        r#"{"type":"urn:shrike:problem:enrolment-rejected","status":401,"detail":"the enrolment token expired","reason":"expired"}"#,
        None,
    ));
    let node = Node::start(Node::config(&stub.url(), &pki.ca_pem, |_, _| {})).await;
    let s = node.until_state("enrol_failed").await;
    assert_eq!(s["last_error"]["code"], "token_expired");
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(
        m.contains("the enrolment token expired") && m.contains("restart shriked"),
        "{m}"
    );
    assert!(!m.contains(TOKEN), "{m}");
    check_status(
        &json!({"version": "0", "commit": "x", "instance": {"name": "web-01", "labels": {}},
        "started_at": "2026-12-28T10:00:00.000Z", "revision": 1, "connectors": [], "engines": [],
        "control_plane": s}),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(stub.requests("/v1/enrol").len(), 1);
    assert_eq!(stub.requests("/v1/link").len(), 0);
    node.serves().await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_file_rules() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    // Missing.
    let node = Node::start(Node::config(&stub.url(), &pki.ca_pem, |cp, dir| {
        cp.enrolment_token_file = dir.join("absent");
    }))
    .await;
    let s = node.until_state("enrol_failed").await;
    assert_eq!(s["last_error"]["code"], "token_file_missing");
    node.stop().await;
    // Readable by others.
    let node = Node::start(Node::config(&stub.url(), &pki.ca_pem, |cp, _| {
        write_private(&cp.enrolment_token_file, TOKEN, 0o644);
    }))
    .await;
    let s = node.until_state("enrol_failed").await;
    assert_eq!(s["last_error"]["code"], "token_file_permissions");
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("chmod 0600")
    );
    node.stop().await;
    assert_eq!(stub.requests("/v1/enrol").len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_credential_is_set_aside() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    let config = Node::config(&stub.url(), &pki.ca_pem, |_, _| {});
    let dir = config.state_dir.join("control-plane");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("credential.json"), "{garbage").unwrap();
    let node = Node::start(config).await;
    node.until_state("connected").await;
    assert_eq!(
        std::fs::read_to_string(dir.join("credential.json.corrupt")).unwrap(),
        "{garbage"
    );
    assert_eq!(node.credential()["instance_id"], ID);
    node.stop().await;
}

/// Links with a credential already stored, so that only `/v1/link` is
/// exercised.
async fn linked_node(stub: &Stub, pki: &Pki, tweak: impl FnOnce(&mut ControlPlane, &Path)) -> Node {
    Node::start(linked_config(&stub.url(), &pki.ca_pem, tweak)).await
}

/// A configuration with a credential for `url` already stored, enrolled
/// with `TOKEN`.
fn linked_config(
    url: &str,
    ca_pem: &str,
    tweak: impl FnOnce(&mut ControlPlane, &Path),
) -> DaemonConfig {
    let config = Node::config(url, ca_pem, tweak);
    let dir = config.state_dir.join("control-plane");
    std::fs::create_dir_all(&dir).unwrap();
    let token_sha256 = {
        let d = ring::digest::digest(&ring::digest::SHA256, TOKEN.as_bytes());
        d.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let cred = json!({"url": url, "instance_id": ID, "secret": "s".repeat(43),
        "token_sha256": token_sha256, "enrolled_at": "2026-12-28T10:00:00.000Z", "pending": null});
    write_private(&dir.join("credential.json"), &cred.to_string(), 0o600);
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_credential_is_retried_hourly() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::CloseAfterAck(4001)));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node.until_state("credential_rejected").await;
    assert_eq!(s["last_error"]["code"], "credential_rejected");
    // Peer text: the close reason is cleaned.
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("stub says?so"),
        "{s}"
    );
    // The close frame was answered (rule 12).
    until("close answer", Duration::from_secs(2), || {
        stub.closes().contains(&4001).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        stub.requests("/v1/link").len(),
        1,
        "retried before the hour"
    );
    assert_eq!(node.status()["state"], "credential_rejected");
    // The credential is kept.
    assert_eq!(node.credential()["instance_id"], ID);
    node.serves().await;
    node.stop().await;

    // 401 on the upgrade: the same.
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Refuse(401, None, r#"{"detail":"not valid"}"#));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node.until_state("credential_rejected").await;
    assert_eq!(s["last_error"]["code"], "credential_rejected");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(stub.requests("/v1/link").len(), 1);
    let shared = node.daemon.as_ref().unwrap().link().unwrap().clone();
    assert_eq!(shared.connects("rejected"), 1);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_states_426_and_4009() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Refuse(
        426,
        None,
        r#"{"detail":"this control plane speaks shrike-link.2"}"#,
    ));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node.until_state("unsupported_link_version").await;
    assert_eq!(s["last_error"]["code"], "unsupported_link_version");
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("shrike-link.2")
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(stub.requests("/v1/link").len(), 1);
    node.serves().await;
    node.stop().await;

    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::CloseAfterAck(4009)));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node.until_state("conflict").await;
    assert_eq!(s["last_error"]["code"], "conflict");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(stub.requests("/v1/link").len(), 1);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_is_honoured_with_retry_after() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Refuse(
        503,
        Some(1),
        r#"{"detail":"Starting; retry in 1 s."}"#,
    ));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node
        .until("503", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "control_plane_error"
        })
        .await;
    assert_eq!(s["state"], "connecting");
    node.until_state("connected").await;
    let links = stub.requests("/v1/link");
    assert_eq!(links.len(), 2);
    let gap = links[1].0 - links[0].0;
    assert!(gap >= Duration::from_secs(1), "{gap:?}");
    assert!(gap < Duration::from_millis(1600), "{gap:?}");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_and_bad_requests_are_protocol_errors() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Refuse(302, None, ""));
    stub.link(LinkReply::Refuse(
        400,
        None,
        r#"{"detail":"no Upgrade header"}"#,
    ));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    node.until_state("connected").await;
    // The last error stays until a newer one: the 400's, naming the proxy.
    let s = node.status();
    assert_eq!(s["last_error"]["code"], "protocol");
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("drops the Upgrade"),
        "{s}"
    );
    // The redirect was not followed: every request went to the stub.
    assert_eq!(stub.requests("/v1/link").len(), 3);
    let shared = node.daemon.as_ref().unwrap().link().unwrap().clone();
    assert_eq!(shared.connects("protocol"), 2);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_ca_file_is_a_tls_error() {
    let pki = pki();
    let other = self::pki();
    let stub = Stub::start(&pki).await;
    let node = Node::start(Node::config(&stub.url(), &other.ca_pem, |_, _| {})).await;
    let s = node
        .until("tls", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "tls"
        })
        .await;
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(
        m.contains("not signed by a CA in control_plane.ca_file"),
        "{m}"
    );
    assert_eq!(s["state"], "enrolling");
    assert!(stub.requests("/v1/enrol").is_empty());
    node.serves().await;
    node.stop().await;
}

/// A proxy that refuses every `CONNECT`, or tunnels it, recording the
/// request lines.
async fn proxy(tunnel: bool) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let Some(req) = read_request(&mut s).await else {
                    return;
                };
                seen.lock()
                    .unwrap()
                    .push(format!("{} {}", req.method, req.path));
                if !tunnel {
                    let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                    return;
                }
                let Ok(mut up) = TcpStream::connect(&req.path).await else {
                    let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = s
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (addr, lines)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refusing_and_tunnelling() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    let (refusing, _) = proxy(false).await;
    let node = Node::start(Node::config(&stub.url(), &pki.ca_pem, |cp, _| {
        cp.proxy = Some(shriked::config::ProxyUrl::parse(&format!("http://{refusing}")).unwrap());
    }))
    .await;
    let s = node
        .until("proxy", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "proxy"
        })
        .await;
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("403 Forbidden"),
        "{s}"
    );
    node.serves().await;
    node.stop().await;
    assert!(stub.requests("/v1/enrol").is_empty());

    // Tunnelled: CONNECT carries the host name, unresolved.
    let (tunnel, lines) = proxy(true).await;
    let url = format!("https://localhost:{}", stub.addr.port());
    let node = Node::start(Node::config(&url, &pki.ca_pem, |cp, _| {
        cp.proxy = Some(shriked::config::ProxyUrl::parse(&format!("http://{tunnel}")).unwrap());
    }))
    .await;
    node.until_state("connected").await;
    let lines = lines.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .all(|l| *l == format!("CONNECT localhost:{}", stub.addr.port())),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 2, "one for the enrolment, one for the link");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silence_drops_the_link_and_relinks() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::Deaf));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    node.until_state("connected").await;
    let s = node
        .until("silence", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("no frame"),
        "{s}"
    );
    until("a second link", Duration::from_secs(3), || {
        (stub.requests("/v1/link").len() >= 2).then_some(())
    })
    .await;
    node.until_state("connected").await;
    // Pings were sent meanwhile.
    node.serves().await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_hello_ack_is_a_protocol_error() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::NoAck));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node
        .until("4003", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "protocol"
        })
        .await;
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("no hello_ack"),
        "{s}"
    );
    until("close 4003", Duration::from_secs(2), || {
        stub.closes().contains(&4003).then_some(())
    })
    .await;
    node.until_state("connected").await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_and_going_away_reconnect() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::CloseAfterAck(4002)));
    stub.link(LinkReply::Up(Script::CloseAfterAck(1001)));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    until("three links", Duration::from_secs(3), || {
        (stub.requests("/v1/link").len() >= 3).then_some(())
    })
    .await;
    node.until_state("connected").await;
    // Both closes were answered.
    let closes = stub.closes();
    assert!(
        closes.contains(&4002) && closes.contains(&1001),
        "{closes:?}"
    );
    // Neither is an error.
    assert!(node.status()["last_error"].is_null(), "{}", node.status());
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_state_directory_keeps_the_link_off_and_serves() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    let config = Node::config(&stub.url(), &pki.ca_pem, |_, _| {});
    // A regular file where the directory belongs: unusable even for root.
    std::fs::create_dir_all(&config.state_dir).unwrap();
    std::fs::write(config.state_dir.join("control-plane"), "").unwrap();
    let node = Node::start(config).await;
    let s = node.until_state("enrol_failed").await;
    assert_eq!(s["last_error"]["code"], "state_dir_permissions");
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(
        m.contains("control-plane")
            && m.contains("chown shrike:shrike")
            && m.contains("chmod 0700"),
        "{m}"
    );
    check_status(
        &json!({"version": "0", "commit": "x", "instance": {"name": "web-01", "labels": {}},
        "started_at": "2026-12-28T10:00:00.000Z", "revision": 1, "connectors": [], "engines": [],
        "control_plane": s}),
    );
    for _ in 0..3 {
        node.serves().await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(stub.requests("/v1/enrol").is_empty());
    assert!(stub.requests("/v1/link").is_empty());
    node.stop().await;
}

/// The test timings with a short connect limit.
fn short_connect() -> Timings {
    Timings {
        connect: Duration::from_millis(500),
        ..timings()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn black_holed_control_plane_hits_the_connect_limit() {
    let pki = pki();
    // TCP accepts, then nothing is ever sent.
    let hole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", hole.local_addr().unwrap().port());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hole.accept().await {
            held.push(s);
        }
    });
    let started = Instant::now();
    let node = Node::start_with(linked_config(&url, &pki.ca_pem, |_, _| {}), short_connect()).await;
    let s = node
        .until("connect limit", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    assert!(started.elapsed() >= Duration::from_millis(500));
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("took over 0.5 s"), "{m}");
    assert_eq!(s["state"], "connecting");
    node.serves().await;
    node.stop().await;

    // TLS completes, then the upgrade gets no answer.
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Silent);
    let node = Node::start_with(
        linked_config(&stub.url(), &pki.ca_pem, |_, _| {}),
        short_connect(),
    )
    .await;
    let s = node
        .until("upgrade limit", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("no complete answer within 0.5 s"), "{m}");
    node.serves().await;
    node.until_state("connected").await;
    node.stop().await;
}

/// A TCP proxy to `to` that passes the client's bytes at once and the
/// server's one byte every 20 ms.
async fn dripping_proxy(to: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(to).await else {
                    return;
                };
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut cr, &mut sw).await;
                });
                let mut b = [0u8; 1];
                while let Ok(1) = sr.read(&mut b).await {
                    if cw.write_all(&b).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_drip_is_bounded_by_the_step_limit() {
    let pki = pki();
    let stub = Stub::start(&pki).await;
    // During the TLS handshake: the server's flight (about 1 KiB) would
    // take over 20 s.
    let drip = dripping_proxy(stub.addr).await;
    let url = format!("https://127.0.0.1:{}", drip.port());
    let started = Instant::now();
    let node = Node::start_with(linked_config(&url, &pki.ca_pem, |_, _| {}), short_connect()).await;
    let s = node
        .until("TLS limit", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    assert!(started.elapsed() < Duration::from_secs(3));
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("took over 0.5 s"), "{m}");
    assert!(stub.requests("/v1/link").is_empty());
    node.serves().await;
    node.stop().await;

    // During the HTTP head of the upgrade answer.
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Drip);
    let node = Node::start_with(
        linked_config(&stub.url(), &pki.ca_pem, |_, _| {}),
        short_connect(),
    )
    .await;
    let s = node
        .until("upgrade limit", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "network"
        })
        .await;
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("no complete answer within 0.5 s"), "{m}");
    node.serves().await;
    node.until_state("connected").await;
    node.stop().await;
}

/// The message limit (C10 "Limits").
const MAX_MESSAGE: usize = 2 << 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_limit_is_2_mib() {
    let pki = pki();
    // Messages of exactly the limit, back to back, are read: each gets
    // error unsupported, and the link stays up.
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::Big(&[MAX_MESSAGE, MAX_MESSAGE])));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    until("two answers", Duration::from_secs(5), || {
        (stub.messages("error").len() >= 2).then_some(())
    })
    .await;
    assert!(stub.closes().is_empty(), "{:?}", stub.closes());
    assert_eq!(stub.requests("/v1/link").len(), 1);
    let s = node.status();
    assert_eq!(s["state"], "connected");
    assert!(s["last_error"].is_null(), "{s}");
    node.serves().await;
    node.stop().await;

    // One byte over: close 1009, protocol.
    let stub = Stub::start(&pki).await;
    stub.link(LinkReply::Up(Script::Big(&[MAX_MESSAGE + 1])));
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node
        .until("1009", Duration::from_secs(5), |s| {
            s["last_error"]["code"] == "protocol"
        })
        .await;
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("over the 2097152-byte limit"), "{m}");
    until("close 1009", Duration::from_secs(2), || {
        stub.closes().contains(&1009).then_some(())
    })
    .await;
    node.serves().await;
    node.until_state("connected").await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_re_enrolment_keeps_the_active_credential() {
    const NEW: &str = "shrk_enrol_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let pki = pki();
    let stub = Stub::start(&pki).await;
    stub.enrol(EnrolReply::Status(
        401,
        r#"{"type":"urn:shrike:problem:enrolment-rejected","status":401,"detail":"unknown token","reason":"invalid"}"#,
        None,
    ));
    // A new token next to an active credential enrolled with TOKEN.
    let node = linked_node(&stub, &pki, |cp, _| {
        write_private(&cp.enrolment_token_file, &format!("{NEW}\n"), 0o600);
    })
    .await;
    let s = node.until_state("connected").await;
    assert_eq!(s["instance_id"], ID);
    assert_eq!(s["last_error"]["code"], "token_invalid");
    assert!(
        s["last_error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown token"),
        "{s}"
    );
    let enrol = stub.requests("/v1/enrol");
    assert_eq!(enrol.len(), 1);
    assert_eq!(
        enrol[0].1.header("authorization"),
        Some(format!("Bearer {NEW}").as_str())
    );
    // The link uses the old credential.
    let link = &stub.requests("/v1/link")[0].1;
    assert_eq!(
        link.header("authorization"),
        Some(format!("Bearer {ID}.{}", "s".repeat(43)).as_str())
    );
    // The file keeps the active credential; pending holds the rejected
    // attempt, so a restart with the same token sends the same secret.
    let cred = node.credential();
    assert_eq!(cred["instance_id"], ID);
    assert_eq!(cred["secret"], "s".repeat(43));
    let sent = serde_json::from_slice::<Value>(&enrol[0].1.body).unwrap();
    assert_eq!(cred["pending"]["secret"], sent["secret"]);
    node.serves().await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_for_another_host_is_a_tls_error() {
    let pki = pki_with(&["other.example"], &rustls::version::TLS13);
    let stub = Stub::start(&pki).await;
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node
        .until("tls", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "tls"
        })
        .await;
    let m = s["last_error"]["message"].as_str().unwrap();
    assert!(m.contains("not valid for the host 127.0.0.1"), "{m}");
    assert!(stub.requests("/v1/link").is_empty());
    node.serves().await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_1_2_only_server_is_a_tls_error() {
    let pki = pki_with(&["localhost", "127.0.0.1"], &rustls::version::TLS12);
    let stub = Stub::start(&pki).await;
    let node = linked_node(&stub, &pki, |_, _| {}).await;
    let s = node
        .until("tls", Duration::from_secs(3), |s| {
            s["last_error"]["code"] == "tls"
        })
        .await;
    assert!(stub.requests("/v1/link").is_empty());
    assert_eq!(s["state"], "connecting");
    node.serves().await;
    node.stop().await;
}
