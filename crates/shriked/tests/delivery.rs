//! Configuration delivery (C10 "Configuration delivery", "Origins and
//! clashes") against a stub control plane that offers bundles and serves
//! the fetches, with faults: each outcome, the clash rules, resume and
//! retry, the state file and restarts, while the daemon serves verdicts.

mod common;
#[allow(dead_code)]
mod contract;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{In, test_limits, testdir};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use shrike_proto::Action;
use shriked::config::{ApiAuth, ControlPlane};
use shriked::link::Timings;
use shriked::resource::{Kind, Resource};
use shriked::revision::Cause;
use shriked::{Daemon, DaemonConfig, Options, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

const ID: &str = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";
const TOKEN: &str = "shrk_enrol_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn pki() -> (String, Arc<rustls::ServerConfig>) {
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
    let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    (ca_cert.pem(), Arc::new(server))
}

fn sha256(b: &[u8]) -> String {
    use std::fmt::Write;
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .iter()
        .fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// What the stub does with one fetch.
#[derive(Debug, Clone)]
enum Fault {
    /// Answer with this status, `Retry-After` and a problem body.
    Status(u16, Option<u64>),
    /// Send the head with the whole length, then this many bytes, then
    /// close.
    DropAfter(usize),
    /// Send the head and this many bytes, then nothing for this long.
    StallAfter(usize, Duration),
    /// Claim this `Content-Length`, send the body.
    Length(u64),
}

#[derive(Default)]
struct State {
    bundles: HashMap<String, Vec<u8>>,
    artifacts: HashMap<String, Vec<u8>>,
    faults: HashMap<String, VecDeque<Fault>>,
    /// Fetch requests: path and `Range`.
    fetches: Vec<(String, Option<String>)>,
    messages: Vec<Value>,
    to_daemon: Option<mpsc::UnboundedSender<Value>>,
    /// Answer `/v1/link` with `503` while set.
    refuse_link: bool,
}

#[derive(Clone)]
struct Stub {
    addr: SocketAddr,
    ca_pem: String,
    st: Arc<Mutex<State>>,
}

impl Stub {
    async fn start() -> Stub {
        let (ca_pem, server) = pki();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = Stub {
            addr: listener.local_addr().unwrap(),
            ca_pem,
            st: Arc::default(),
        };
        let acceptor = TlsAcceptor::from(server);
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

    /// Adds a bundle of `resources` (each `(config_set, resource)`) and
    /// `artifacts`; returns its digest.
    fn bundle(&self, resources: &[(&str, Value)], artifacts: &[&[u8]]) -> String {
        let mut st = self.st.lock().unwrap();
        let mut list = Vec::new();
        for a in artifacts {
            let h = sha256(a);
            list.push(json!({"ref": format!("sha256:{h}"), "size_bytes": a.len()}));
            st.artifacts.insert(h, a.to_vec());
        }
        let body = json!({"format": "shrike-bundle", "format_version": 1,
            "resources": resources.iter().map(|(s, r)| json!({"config_set": s, "resource": r})).collect::<Vec<_>>(),
            "artifacts": list});
        let bytes = body.to_string().into_bytes();
        let digest = format!("sha256:{}", sha256(&bytes));
        st.bundles.insert(digest.clone(), bytes);
        digest
    }

    fn fault(&self, path: &str, f: Fault) {
        self.st
            .lock()
            .unwrap()
            .faults
            .entry(path.to_owned())
            .or_default()
            .push_back(f);
    }

    fn fetches(&self, prefix: &str) -> Vec<(String, Option<String>)> {
        self.st
            .lock()
            .unwrap()
            .fetches
            .iter()
            .filter(|(p, _)| p.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn messages(&self, typ: &str) -> Vec<Value> {
        self.st
            .lock()
            .unwrap()
            .messages
            .iter()
            .filter(|m| m["type"] == typ)
            .cloned()
            .collect()
    }

    /// Sends `msg` on the open link.
    async fn send(&self, msg: Value) {
        let tx = until("an open link", Duration::from_secs(5), || {
            self.st.lock().unwrap().to_daemon.clone()
        })
        .await;
        tx.send(msg).unwrap();
    }

    /// Sends a `config_offer` with id `id` on the open link.
    async fn offer(&self, id: &str, digest: &str) {
        let tx = until("an open link", Duration::from_secs(5), || {
            self.st.lock().unwrap().to_daemon.clone()
        })
        .await;
        let msg = json!({"type": "config_offer", "id": id, "reply_to": null,
            "body": {"digest": digest, "size_bytes": 10, "config_sets": [{"name": "prod", "version": 7}]}});
        tx.send(msg).unwrap();
    }

    /// Drops the open link without a close frame, as a network failure
    /// does.
    async fn kick(&self) {
        let tx = until("an open link", Duration::from_secs(5), || {
            self.st.lock().unwrap().to_daemon.clone()
        })
        .await;
        tx.send(Value::Null).unwrap();
    }

    /// Waits for hello number `n` (from 1) and returns it.
    async fn hello(&self, n: usize) -> Value {
        until(&format!("hello {n}"), Duration::from_secs(10), || {
            self.messages("hello").get(n - 1).cloned()
        })
        .await
    }

    fn refuse_link(&self, on: bool) {
        self.st.lock().unwrap().refuse_link = on;
    }

    /// The `config_result` answering `id`.
    async fn result(&self, id: &str) -> Value {
        until(
            &format!("config_result for {id}"),
            Duration::from_secs(10),
            || {
                self.messages("config_result")
                    .into_iter()
                    .find(|m| m["reply_to"] == id)
            },
        )
        .await["body"]
            .clone()
    }

    async fn serve(&self, mut tls: tokio_rustls::server::TlsStream<TcpStream>) {
        let Some((path, headers)) = read_request(&mut tls).await else {
            return;
        };
        let header = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        if path == "/v1/enrol" {
            respond(
                &mut tls,
                201,
                &[],
                json!({"instance_id": ID}).to_string().as_bytes(),
            )
            .await;
            return;
        }
        if path == "/v1/link" && self.st.lock().unwrap().refuse_link {
            respond(&mut tls, 503, &[], br#"{"detail":"not now"}"#).await;
            return;
        }
        if path == "/v1/link" {
            let key = header("sec-websocket-key").unwrap_or_default();
            let accept =
                tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
            let head = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: shrike-link.1\r\n\r\n"
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            let ws = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
            self.link(ws).await;
            return;
        }
        let range = header("range");
        self.st
            .lock()
            .unwrap()
            .fetches
            .push((path.clone(), range.clone()));
        let fault = self
            .st
            .lock()
            .unwrap()
            .faults
            .get_mut(&path)
            .and_then(VecDeque::pop_front);
        let body = {
            let st = self.st.lock().unwrap();
            if let Some(d) = path.strip_prefix("/v1/link/bundles/") {
                st.bundles.get(d).cloned()
            } else if let Some(r) = path.strip_prefix("/v1/link/artifacts/sha256:") {
                st.artifacts.get(r).cloned()
            } else {
                None
            }
        };
        if let Some(Fault::Status(s, retry)) = fault {
            let r = retry.map(|r| ("Retry-After", r.to_string()));
            respond(&mut tls, s, r.as_slice(), br#"{"detail":"stub fault"}"#).await;
            return;
        }
        let Some(body) = body else {
            respond(&mut tls, 404, &[], br#"{"detail":"no such thing"}"#).await;
            return;
        };
        let first: usize = range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .and_then(|r| r.strip_suffix('-'))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        if range.is_some() && first >= body.len() {
            let cr = ("Content-Range", format!("bytes */{}", body.len()));
            respond(&mut tls, 416, &[cr], br#"{"detail":"range"}"#).await;
            return;
        }
        let (status, extra) = if range.is_some() {
            (
                206,
                vec![(
                    "Content-Range",
                    format!("bytes {first}-{}/{}", body.len() - 1, body.len()),
                )],
            )
        } else {
            (200, Vec::new())
        };
        let part = &body[first..];
        match fault {
            Some(Fault::DropAfter(n)) => {
                let head = head(status, &extra, part.len() as u64);
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&part[..n.min(part.len())]).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            }
            Some(Fault::StallAfter(n, d)) => {
                let head = head(status, &extra, part.len() as u64);
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&part[..n.min(part.len())]).await;
                let _ = tls.flush().await;
                tokio::time::sleep(d).await;
            }
            Some(Fault::Length(n)) => {
                let head = head(status, &extra, n);
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(part).await;
                let _ = tls.shutdown().await;
            }
            _ => respond(&mut tls, status, &extra, part).await,
        }
    }

    async fn link<S>(&self, mut ws: WebSocketStream<S>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Some(Ok(Message::Text(t))) = ws.next().await else {
            return;
        };
        let hello: Value = serde_json::from_str(t.as_str()).unwrap();
        self.st.lock().unwrap().messages.push(hello.clone());
        let ack = json!({"type": "hello_ack", "id": "01JF8Z3W5V9Q4H2N6M7K8P0R1T", "reply_to": hello["id"],
            "body": {"instance_id": ID, "capabilities": ["config"], "events_cursor": null, "time": "2026-12-28T10:00:00.000Z"}});
        ws.send(Message::text(ack.to_string())).await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.st.lock().unwrap().to_daemon = Some(tx);
        loop {
            tokio::select! {
                m = rx.recv() => {
                    let Some(m) = m.filter(|m| !m.is_null()) else {
                        self.st.lock().unwrap().to_daemon = None;
                        return;
                    };
                    if ws.send(Message::text(m.to_string())).await.is_err() {
                        return;
                    }
                }
                item = ws.next() => match item {
                    Some(Ok(Message::Text(t))) => {
                        let v: Value = serde_json::from_str(t.as_str()).unwrap();
                        self.st.lock().unwrap().messages.push(v);
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        self.st.lock().unwrap().to_daemon = None;
                        return;
                    }
                    Some(Ok(_)) => {}
                },
            }
        }
    }
}

fn head(status: u16, extra: &[(&str, String)], len: u64) -> String {
    let mut h = format!("HTTP/1.1 {status} X\r\nContent-Length: {len}\r\nConnection: close\r\n");
    for (k, v) in extra {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    h
}

async fn respond<S: tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    status: u16,
    extra: &[(&str, String)],
    body: &[u8],
) {
    let mut out = head(status, extra, body.len() as u64).into_bytes();
    out.extend_from_slice(body);
    let _ = s.write_all(&out).await;
    let _ = s.shutdown().await;
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
) -> Option<(String, Vec<(String, String)>)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let text = String::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let path = lines.next()?.split(' ').nth(1)?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.ok()?;
    Some((path, headers))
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

fn timings() -> Timings {
    Timings {
        connect: Duration::from_secs(2),
        hello_ack: Duration::from_secs(2),
        ping: Duration::from_millis(200),
        silence: Duration::from_secs(5),
        status_min: Duration::from_millis(50),
        status_max: Duration::from_millis(500),
        first_window: Duration::ZERO,
        wide_window: Duration::from_millis(100),
        cap: Duration::from_millis(200),
        base: Duration::from_millis(20),
        hourly: Duration::from_secs(60),
        close_wait: Duration::from_millis(300),
        no_progress: Duration::from_secs(1),
        free_space_min: 0,
    }
}

// --- Resources ------------------------------------------------------------

fn engine(name: &str, verdict: &str) -> Value {
    json!({"kind": "EngineConfig", "name": name, "engine": "noop", "spec": {"verdict": verdict}})
}

fn policy(name: &str, config: &str) -> Value {
    json!({"kind": "Policy", "name": name, "engines": [{"config": config, "mode": "block"}]})
}

fn site(name: &str, policy: &str) -> Value {
    json!({"kind": "Site", "name": name, "policy": policy})
}

/// A test engine kind `gate` whose build waits while the gate is closed:
/// it holds an activation (which builds engines) open.
#[derive(Default)]
struct Gate {
    /// Closed, and builds started.
    state: Mutex<(bool, usize)>,
    turn: std::sync::Condvar,
}

impl Gate {
    fn close(&self) {
        self.state.lock().unwrap().0 = true;
    }

    fn open(&self) {
        self.state.lock().unwrap().0 = false;
        self.turn.notify_all();
    }

    fn builds(&self) -> usize {
        self.state.lock().unwrap().1
    }
}

struct GateFactory(Arc<Gate>);

impl shrike_core::EngineFactory for GateFactory {
    fn kind(&self) -> &'static str {
        "gate"
    }
    fn version(&self) -> &'static str {
        "0"
    }
    fn config_schema(&self) -> Value {
        json!({})
    }
    fn build(
        &self,
        _: &Value,
        deps: &shrike_core::EngineDeps,
    ) -> Result<Arc<dyn shrike_core::Engine>, shrike_core::ConfigError> {
        let mut g = self.0.state.lock().unwrap();
        g.1 += 1;
        while g.0 {
            g = self.0.turn.wait(g).unwrap();
        }
        drop(g);
        shrike_core::EngineFactory::build(&engine_noop::NoopFactory, &json!({}), deps)
    }
}

/// SHA-256 of `testdata/model-bundle/valid/tiny.swm`.
const TINY: &str = "9d902d8b716be03297c7c7dc8f8f2fe270952e1997383fd779fc0214134c032c";

fn tiny_bundle() -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/model-bundle/valid/tiny.swm"),
    )
    .unwrap()
}

/// A daemon with a `control_plane` block and the admin API (no token).
struct Node {
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
    config: DaemonConfig,
    timings: Timings,
    gate: Arc<Gate>,
}

impl Node {
    fn config(stub: &Stub) -> DaemonConfig {
        let dir = testdir();
        let mut config = DaemonConfig::default();
        config.connector.socket = dir.join("s.sock");
        config.resources_dir = dir.join("resources");
        config.state_dir = dir.join("state");
        config.instance.name = "web-01".into();
        config.api.listen = "127.0.0.1:0".parse().unwrap();
        config.api.auth = ApiAuth::None;
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, &stub.ca_pem).unwrap();
        let token = dir.join("enrolment-token");
        std::fs::write(&token, format!("{TOKEN}\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        config.control_plane = Some(ControlPlane {
            url: shriked::config::CpUrl::parse(&stub.url()).unwrap(),
            enrolment_token_file: token,
            ca_file: Some(ca),
            proxy: None,
        });
        config
    }

    async fn start(config: DaemonConfig, timings: Timings) -> Node {
        let gate = Arc::new(Gate::default());
        let mut registry = Registry::builtin();
        registry
            .register(Arc::new(GateFactory(Arc::clone(&gate))))
            .unwrap();
        let options = Options {
            registry,
            defaults: Vec::new(),
            limits: test_limits(),
            link: timings.clone(),
            ..Options::default()
        };
        let daemon = Daemon::start(&config, options).await.unwrap();
        let builtin = config.state_dir.join("no-builtin");
        let server = shriked::api::start_with(&config, &daemon, None, builtin)
            .await
            .unwrap();
        Node {
            daemon: Some(daemon),
            server: Some(server),
            config,
            timings,
            gate,
        }
    }

    async fn restart(mut self) -> Node {
        let (config, timings) = (self.config.clone(), self.timings.clone());
        self.halt().await;
        Node::start(config, timings).await
    }

    async fn halt(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop().await;
        }
        if let Some(d) = self.daemon.take() {
            d.stop().await;
        }
    }

    fn daemon(&self) -> &Daemon {
        self.daemon.as_ref().unwrap()
    }

    fn manager(&self) -> &shriked::ConfigManager {
        self.daemon().manager()
    }

    fn status(&self) -> Value {
        self.daemon().link().unwrap().to_json()
    }

    async fn connected(&self) {
        let end = Instant::now() + Duration::from_secs(5);
        while self.status()["state"] != "connected" {
            assert!(Instant::now() < end, "{}", self.status());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Writes api resources as one change set.
    fn apply(&self, resources: &[Value]) {
        let parsed = resources
            .iter()
            .map(|v| Resource::from_json(v.clone()).unwrap())
            .collect();
        self.manager().apply(parsed, Cause::Apply, false).unwrap();
    }

    fn origin(&self, kind: Kind, name: &str) -> Option<Value> {
        self.manager()
            .get(kind, name)
            .map(|(v, _)| v["origin"].clone())
    }

    /// The verdict for one request to site `default`.
    async fn verdict(&self) -> Action {
        let mut c = common::Connector::connect(&self.config.connector.socket).await;
        c.hello(1).await;
        let v = c.get(1, "default").await;
        assert!(matches!(v, In::Verdict { .. }), "{v:?}");
        v.action()
    }

    /// One admin API request, checked against C3.
    async fn api(&self, method: &str, path: &str, body: Option<&Value>) -> contract::Resp {
        let addr = self.server.as_ref().unwrap().local_addr();
        let mut s = TcpStream::connect(addr).await.unwrap();
        let bytes = body
            .map(|b| serde_json::to_vec(b).unwrap())
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            bytes.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(&bytes).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&out[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let mut body = out[end + 4..].to_vec();
        // Chunked responses: the API answers JSON with Content-Length;
        // nothing to undo here.
        if body.ends_with(b"\r\n") && body.starts_with(b"0") {
            body.clear();
        }
        let resp = contract::Resp {
            status,
            headers,
            body,
        };
        contract::Contract::load().check(method, path, &resp);
        resp
    }

    fn state_file(&self) -> PathBuf {
        self.config.state_dir.join("control-plane/delivery.json")
    }

    fn temp_files(&self) -> Vec<String> {
        std::fs::read_dir(self.config.state_dir.join("artifacts"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".upload-"))
            .collect()
    }

    async fn stop(mut self) {
        self.halt().await;
    }
}

fn metric(node: &Node, outcome: &str) -> u64 {
    node.daemon().link().unwrap().deliveries(outcome)
}

// --- Tests ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivered_resources_shadow_api_ones_and_survive_a_restart() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    assert_eq!(node.verdict().await, Action::Allow);
    let before = node.manager().revision();

    // Activated: one revision with cause delivery; Site default is taken
    // from the api resource, which is kept.
    let art = vec![7u8; 300_000];
    let d1 = stub.bundle(
        &[
            ("prod", engine("blocker", "block")),
            ("prod", policy("strict", "blocker")),
            (
                "prod",
                json!({"kind": "Site", "name": "default", "policy": "strict", "origin": "api"}),
            ),
        ],
        &[&art],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R10", &d1).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R10").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    let rev = node.manager().revision();
    assert_eq!(r["revision"], rev);
    assert_eq!(rev, before + 1);
    assert_eq!(r["replaced"], json!([{"kind": "Site", "name": "default"}]));
    let revision = node.manager().get_revision(rev).unwrap();
    assert_eq!(revision.cause, Cause::Delivery);
    let changes = serde_json::to_value(&revision.changes).unwrap();
    assert!(
        changes
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "Site", "name": "default", "operation": "replaced", "origin": "control_plane"})),
        "{changes}"
    );
    assert_eq!(node.verdict().await, Action::Block);
    assert!(
        node.config
            .state_dir
            .join("artifacts")
            .join(sha256(&art))
            .is_file()
    );
    assert!(node.temp_files().is_empty());
    assert_eq!(metric(&node, "activated"), 1);

    // GET serves origin and control_plane; a local write gets 409
    // read-only with the extension (C3, checked against the contract).
    let got = node.api("GET", "/v1/sites/default", None).await;
    assert_eq!(got.status, 200);
    let v = got.json();
    assert_eq!(v["origin"], "control_plane");
    assert_eq!(
        v["control_plane"],
        json!({"url": stub.url(), "config_set": "prod"})
    );
    let put = node
        .api("PUT", "/v1/sites/default", Some(&site("default", "local")))
        .await;
    assert_eq!(put.status, 409);
    let p = put.json();
    assert_eq!(p["type"], "urn:shrike:problem:read-only");
    assert_eq!(
        p["detail"],
        format!(
            "Site \"default\" is managed by the control plane {} (config set prod): change it there",
            stub.url()
        )
    );
    assert_eq!(p["control_plane"]["config_set"], "prod");
    let del = node.api("DELETE", "/v1/policies/strict", None).await;
    assert_eq!(del.status, 409);
    let rv = node.api("GET", &format!("/v1/revisions/{rev}"), None).await;
    assert_eq!(rv.json()["cause"], "delivery");

    // Rollback restores api resources only; the shadowed name is skipped.
    let rb = node
        .api("POST", &format!("/v1/revisions/{before}/rollback"), None)
        .await;
    assert_eq!(rb.status, 200, "{}", rb.text());
    assert_eq!(
        rb.json()["skipped"],
        json!([{"kind": "Site", "name": "default"}])
    );
    assert_eq!(
        node.origin(Kind::Site, "default"),
        Some(json!("control_plane"))
    );

    // State and status.
    let state: Value = serde_json::from_slice(&std::fs::read(node.state_file()).unwrap()).unwrap();
    assert_eq!(state["digest"], d1);
    assert_eq!(state["instance_id"], ID);
    assert_eq!(state["url"], stub.url());
    assert_eq!(
        state["config_sets"],
        json!([{"name": "prod", "version": 7}])
    );
    assert_eq!(state["owners"].as_array().unwrap().len(), 3);
    assert_eq!(node.status()["delivery"]["digest"], d1);

    // The same digest again: unchanged, nothing fetched.
    let fetched = stub.fetches("/v1/link/bundles/").len();
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R11", &d1).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R11").await;
    assert_eq!(r["outcome"], "unchanged");
    assert_eq!(stub.fetches("/v1/link/bundles/").len(), fetched);

    // A restart keeps the delivered resources (from the newest revision)
    // and says so in hello.
    let rev = node.manager().revision();
    let node = node.restart().await;
    node.connected().await;
    assert_eq!(node.manager().revision(), rev);
    assert_eq!(
        node.origin(Kind::Site, "default"),
        Some(json!("control_plane"))
    );
    let hello = stub.messages("hello").pop().unwrap();
    assert_eq!(hello["body"]["delivery"]["digest"], d1);
    assert_eq!(hello["body"]["capabilities"], json!(["config"]));
    assert_eq!(node.verdict().await, Action::Block);

    // A crash between the revision and delivery.json: the offer returns
    // and is answered unchanged, with no new revision.
    let mut node = node;
    node.halt().await;
    std::fs::remove_file(node.state_file()).unwrap();
    let node = node.restart().await;
    node.connected().await;
    assert!(stub.messages("hello").pop().unwrap()["body"]["delivery"].is_null());
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R12", &d1).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R12").await;
    assert_eq!(r["outcome"], "unchanged", "{r}");
    assert_eq!(node.manager().revision(), rev);
    assert!(node.state_file().is_file());

    // An empty bundle removes the delivered resources: the api Site
    // default is back (replaced, origin api).
    let d2 = stub.bundle(&[], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R13", &d2).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R13").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert_eq!(r["replaced"], json!([]));
    let revision = node
        .manager()
        .get_revision(node.manager().revision())
        .unwrap();
    let changes = serde_json::to_value(&revision.changes).unwrap();
    assert!(
        changes.as_array().unwrap().contains(
            &json!({"kind": "Site", "name": "default", "operation": "replaced", "origin": "api"})
        ),
        "{changes}"
    );
    assert_eq!(node.origin(Kind::Site, "default"), Some(json!("api")));
    assert_eq!(node.verdict().await, Action::Allow);

    // delivery.json is reset when the instance id changes (re-enrolment).
    let mut node = node;
    node.halt().await;
    let mut state: Value =
        serde_json::from_slice(&std::fs::read(node.state_file()).unwrap()).unwrap();
    state["instance_id"] = "01JF8Z3W5V9Q4H2N6M7K8P0R1Z".into();
    std::fs::write(node.state_file(), state.to_string()).unwrap();
    let node = node.restart().await;
    assert!(node.status()["delivery"].is_null());
    assert!(!node.state_file().exists());

    // And when the control plane url changes.
    let mut node = node;
    node.halt().await;
    std::fs::write(
        node.state_file(),
        json!({"url": "https://cp.example.com", "instance_id": ID, "digest": d1,
               "config_sets": [], "owners": []})
        .to_string(),
    )
    .unwrap();
    let node = node.restart().await;
    assert!(node.status()["delivery"].is_null());
    assert!(!node.state_file().exists());
    node.stop().await;
}

/// C10 "Unassigned, unreachable, detached" rule 2: a start without the
/// `control_plane` block adopts the delivered resources as api resources
/// (cause `detach`), replacing the api resource a delivery shadowed, and
/// deletes delivery.json; the credential stays. A second start changes
/// nothing. Re-attached, the daemon links without a token, reports no
/// delivery, and the next delivery shadows the adopted resources again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_adopts_delivered_resources_and_reattach_shadows_them() {
    let stub = Stub::start().await;
    let config = Node::config(&stub);
    let node = Node::start(config.clone(), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    let d1 = stub.bundle(
        &[
            ("prod", engine("blocker", "block")),
            ("prod", policy("strict", "blocker")),
            ("prod", site("default", "strict")),
        ],
        &[],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R20", &d1).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R20").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    let delivered = node.manager().revision();
    let state_file = node.state_file();
    let credential = config.state_dir.join("control-plane/credential.json");
    assert!(state_file.is_file() && credential.is_file());

    // Detach: one revision, cause detach; Site default is the adopted one
    // (it blocks); the api one it shadowed stays in the delivery revision.
    let mut detached = config.clone();
    detached.control_plane = None;
    let mut node = node;
    node.halt().await;
    let node = Node::start(detached.clone(), timings()).await;
    let rev = node.manager().revision();
    assert_eq!(rev, delivered + 1);
    let revision = node.manager().get_revision(rev).unwrap();
    assert_eq!(revision.cause, Cause::Detach);
    let changes = serde_json::to_value(&revision.changes).unwrap();
    assert_eq!(
        changes,
        json!([
            {"kind": "EngineConfig", "name": "blocker", "operation": "replaced", "origin": "api"},
            {"kind": "Policy", "name": "strict", "operation": "replaced", "origin": "api"},
            {"kind": "Site", "name": "default", "operation": "replaced", "origin": "api"},
        ])
    );
    assert_eq!(node.origin(Kind::Site, "default"), Some(json!("api")));
    assert_eq!(
        node.manager().get(Kind::Site, "default").unwrap().0["policy"],
        "strict"
    );
    assert!(node.manager().delivered().is_empty());
    assert_eq!(node.verdict().await, Action::Block);
    assert!(!state_file.exists(), "delivery.json is deleted");
    assert!(credential.is_file(), "the credential stays");
    assert!(node.daemon().link().is_none());
    let old = node.manager().get_revision(delivered).unwrap();
    assert!(
        old.resources
            .iter()
            .any(|r| r["kind"] == "Site" && r["origin"] == "control_plane")
    );
    // Adopted resources are local: a write is accepted.
    let put = node
        .api(
            "PUT",
            "/v1/policies/strict",
            Some(&policy("strict", "blocker")),
        )
        .await;
    assert_eq!(put.status, 200, "{}", put.text());

    // A restart after the detach changes nothing.
    let node = node.restart().await;
    assert_eq!(node.manager().revision(), rev);
    assert_eq!(node.origin(Kind::Site, "default"), Some(json!("api")));

    // Re-attach: no token needed (the token file is gone), no delivery
    // reported; the next delivery shadows the adopted Site again.
    let mut node = node;
    node.halt().await;
    if let Some(cp) = &config.control_plane {
        std::fs::remove_file(&cp.enrolment_token_file).unwrap();
    }
    let node = Node::start(config, timings()).await;
    node.connected().await;
    assert!(stub.messages("hello").pop().unwrap()["body"]["delivery"].is_null());
    let d2 = stub.bundle(&[("prod", site("default", "local"))], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R21", &d2).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R21").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert_eq!(r["replaced"], json!([{"kind": "Site", "name": "default"}]));
    assert_eq!(
        node.origin(Kind::Site, "default"),
        Some(json!("control_plane"))
    );
    assert_eq!(node.verdict().await, Action::Allow);
    // The empty bundle brings the adopted Site back.
    let d3 = stub.bundle(&[], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R22", &d3).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R22").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert_eq!(node.origin(Kind::Site, "default"), Some(json!("api")));
    assert_eq!(node.verdict().await, Action::Block);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_bundles_are_rejected_with_paths_and_change_nothing() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.connected().await;
    let d1 = stub.bundle(
        &[
            ("prod", engine("blocker", "block")),
            ("prod", policy("strict", "blocker")),
            ("prod", site("default", "strict")),
        ],
        &[],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R20", &d1).await;
    assert_eq!(
        stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R20").await["outcome"],
        "activated"
    );
    // An api resource that references a delivered one (references cross
    // origins).
    node.apply(&[site("shop", "strict")]);
    let rev = node.manager().revision();

    // Validation: paths into the bundle.
    let bad = stub.bundle(
        &[
            ("prod", engine("blocker", "block")),
            (
                "prod",
                json!({"kind": "Site", "name": "x", "policy": "strict", "deadline_ms": 0}),
            ),
            ("prod", policy("strict", "missing")),
        ],
        &[],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R21", &bad).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R21").await;
    assert_eq!(r["outcome"], "rejected", "{r}");
    assert_eq!(r["revision"], rev);
    let paths: Vec<&str> = r["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"/resources/1/resource/deadline_ms"), "{r}");
    assert!(
        paths.contains(&"/resources/2/resource/engines/0/config"),
        "{r}"
    );

    // Removing a resource another origin references names the referrer.
    let removes = stub.bundle(&[("prod", engine("blocker", "block"))], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R22", &removes).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R22").await;
    assert_eq!(r["outcome"], "rejected", "{r}");
    let e = r["errors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "shop")
        .unwrap_or_else(|| panic!("{r}"));
    assert_eq!(e["kind"], "Site");
    assert_eq!(e["path"], "");
    assert!(
        e["message"].as_str().unwrap().contains("Policy \"strict\""),
        "{e}"
    );

    assert_eq!(node.manager().revision(), rev);
    assert_eq!(node.status()["delivery"]["digest"], d1);
    assert_eq!(metric(&node, "rejected"), 2);
    assert_eq!(node.verdict().await, Action::Block);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_and_deliveries_cannot_define_the_same_name() {
    let stub = Stub::start().await;
    let config = Node::config(&stub);
    std::fs::write(
        config.resources_dir.join("local.yaml"),
        "kind: EngineConfig\nname: pass\nengine: noop\n---\nkind: Policy\nname: local\nengines:\n  - {config: pass, mode: block}\n",
    )
    .unwrap();
    let node = Node::start(config, timings()).await;
    node.connected().await;

    // A delivery naming a file resource is rejected, naming the file.
    let clash = stub.bundle(&[("prod", engine("pass", "block"))], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R30", &clash).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R30").await;
    assert_eq!(r["outcome"], "rejected", "{r}");
    let e = &r["errors"][0];
    assert_eq!(e["path"], "/resources/0/resource");
    assert!(e["file"].as_str().unwrap().ends_with("local.yaml"), "{e}");

    // A delivered resource referencing a file resource is fine.
    let ok = stub.bundle(
        &[
            ("prod", site("default", "local")),
            ("prod", policy("strict", "pass")),
        ],
        &[],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R31", &ok).await;
    assert_eq!(
        stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R31").await["outcome"],
        "activated"
    );
    let rev = node.manager().revision();

    // A reload bringing a file resource under a delivered name fails.
    std::fs::write(
        node.config.resources_dir.join("more.yaml"),
        "kind: Policy\nname: strict\nengines:\n  - {config: pass, mode: detect}\n",
    )
    .unwrap();
    let err = node.manager().reload(false).unwrap_err().to_string();
    assert!(err.contains("control plane"), "{err}");
    assert_eq!(node.manager().revision(), rev);

    // So does a start: the newest revision stays active as it is.
    let node = node.restart().await;
    assert_eq!(node.manager().revision(), rev);
    assert_eq!(
        node.origin(Kind::Policy, "strict"),
        Some(json!("control_plane"))
    );
    assert_eq!(node.verdict().await, Action::Allow);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_failures_are_reported_and_leave_nothing_behind() {
    let stub = Stub::start().await;
    let mut t = timings();
    let node = Node::start(Node::config(&stub), t.clone()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    let rev = node.manager().revision();
    let failed = |r: &Value| {
        assert_eq!(r["outcome"], "failed", "{r}");
        assert_eq!(r["revision"], rev);
        assert_eq!(r["errors"].as_array().unwrap().len(), 1);
        r["errors"][0]["message"].as_str().unwrap().to_owned()
    };

    // Not served.
    let missing = format!("sha256:{}", "e".repeat(64));
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R40", &missing).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R40").await);
    assert!(m.contains("404"), "{m}");

    // Bytes that do not match the digest.
    let d = stub.bundle(&[("prod", site("other", "local"))], &[]);
    let wrong = format!("sha256:{}", "f".repeat(64));
    {
        let mut st = stub.st.lock().unwrap();
        let b = st.bundles[&d].clone();
        st.bundles.insert(wrong.clone(), b);
    }
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R41", &wrong).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R41").await);
    assert!(m.contains("not the one offered"), "{m}");

    // Over 4 MiB.
    stub.fault(&format!("/v1/link/bundles/{d}"), Fault::Length(5 << 20));
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R42", &d).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R42").await);
    assert!(m.contains("4 MiB"), "{m}");

    // A persistent error on an artifact: the first 500s are retried
    // (Retry-After 0 keeps the test short), the fourth ends the offer.
    let art = vec![1u8; 1000];
    let with_art = stub.bundle(&[("prod", site("other", "local"))], &[&art]);
    let path = format!("/v1/link/artifacts/sha256:{}", sha256(&art));
    for _ in 0..4 {
        stub.fault(&path, Fault::Status(500, Some(0)));
    }
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R43", &with_art).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R43").await);
    assert!(
        m.contains("500") && m.contains("stub fault") && m.contains("3 retries"),
        "{m}"
    );
    assert_eq!(stub.fetches(&path).len(), 4);

    // A stalled artifact fetch, no byte for the limit, again and again:
    // retried like a dropped connection, then failed.
    for _ in 0..4 {
        stub.fault(&path, Fault::StallAfter(0, Duration::from_secs(3)));
    }
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R44", &with_art).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R44").await);
    assert!(
        m.contains("no progress for 1 s") && m.contains("3 retries made no progress"),
        "{m}"
    );

    // A malformed offer is answered failed, with the revision.
    stub.send(
        json!({"type": "config_offer", "id": "01JF8Z3W5V9Q4H2N6M7K8P0R46", "reply_to": null,
        "body": {"digest": "md5:x"}}),
    )
    .await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R46").await);
    assert!(m.contains("digest"), "{m}");
    assert!(stub.messages("error").is_empty());

    assert_eq!(node.manager().revision(), rev);
    assert!(node.temp_files().is_empty(), "{:?}", node.temp_files());
    assert_eq!(metric(&node, "failed"), 6);

    // Not enough free space: checked before the first artifact byte.
    let fetched = stub.fetches(&path).len();
    t.free_space_min = u64::MAX / 4;
    let node = {
        let mut node = node;
        node.timings = t;
        node.restart().await
    };
    node.connected().await;
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R45", &with_art).await;
    let m = failed(&stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R45").await);
    assert!(m.contains("need 1000 bytes") && m.contains("free"), "{m}");
    assert_eq!(stub.fetches(&path).len(), fetched);
    assert_eq!(node.verdict().await, Action::Allow);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetches_resume_retry_and_accept_416_when_complete() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.connected().await;
    let a = (0..200_000u32)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<u8>>();
    let b = vec![9u8; 5000];
    let d = stub.bundle(&[], &[&a, &b]);
    let (pa, pb) = (
        format!("/v1/link/artifacts/sha256:{}", sha256(&a)),
        format!("/v1/link/artifacts/sha256:{}", sha256(&b)),
    );
    // The bundle: 503 then 429 (Retry-After 0), then served.
    let bundle_path = format!("/v1/link/bundles/{d}");
    stub.fault(&bundle_path, Fault::Status(503, Some(0)));
    stub.fault(&bundle_path, Fault::Status(429, Some(0)));
    // Then a single 502, which is retried too.
    stub.fault(&bundle_path, Fault::Status(502, None));
    // Artifact a: dropped twice, then stalled past the no-progress limit,
    // resumed with Range each time.
    stub.fault(&pa, Fault::DropAfter(70_000));
    stub.fault(&pa, Fault::DropAfter(70_000));
    stub.fault(&pa, Fault::StallAfter(50_000, Duration::from_secs(3)));
    // Artifact b: every byte, then the connection fails; the resume gets
    // 416 with bytes */5000, which is complete.
    stub.fault(&pb, Fault::Length(5001));
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R50", &d).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R50").await;
    // Nothing to change: the artifacts are fetched, the (empty) set of
    // delivered resources is the same.
    assert_eq!(r["outcome"], "unchanged", "{r}");
    assert_eq!(stub.fetches(&bundle_path).len(), 4);
    let ranges: Vec<Option<String>> = stub.fetches(&pa).into_iter().map(|(_, r)| r).collect();
    assert_eq!(
        ranges,
        [
            None,
            Some("bytes=70000-".to_owned()),
            Some("bytes=140000-".to_owned()),
            Some("bytes=190000-".to_owned())
        ]
    );
    let ranges: Vec<Option<String>> = stub.fetches(&pb).into_iter().map(|(_, r)| r).collect();
    assert_eq!(ranges, [None, Some("bytes=5000-".to_owned())]);
    let dir = node.config.state_dir.join("artifacts");
    assert_eq!(std::fs::read(dir.join(sha256(&a))).unwrap(), a);
    assert_eq!(std::fs::read(dir.join(sha256(&b))).unwrap(), b);
    assert!(node.temp_files().is_empty());
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_offer_supersedes_the_running_one() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    let art = vec![3u8; 100_000];
    let slow = stub.bundle(&[("prod", site("slow", "local"))], &[&art]);
    let path = format!("/v1/link/artifacts/sha256:{}", sha256(&art));
    // The artifact stalls after a few bytes (below the no-progress limit).
    stub.fault(&path, Fault::StallAfter(1000, Duration::from_millis(900)));
    let fast = stub.bundle(&[("prod", site("fast", "local"))], &[]);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R60", &slow).await;
    until("the artifact fetch", Duration::from_secs(5), || {
        (!stub.fetches(&path).is_empty()).then_some(())
    })
    .await;
    // Verdicts are served while a fetch runs.
    assert_eq!(node.verdict().await, Action::Allow);
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R61", &fast).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R60").await;
    assert_eq!(r["outcome"], "superseded", "{r}");
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R61").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert!(node.origin(Kind::Site, "fast").is_some());
    assert!(node.origin(Kind::Site, "slow").is_none());
    assert_eq!(metric(&node, "superseded"), 1);
    // The superseded fetch left no temporary file.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(node.temp_files().is_empty(), "{:?}", node.temp_files());
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_break_abandons_an_offer_and_its_fetch() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    stub.hello(1).await;
    let art = vec![5u8; 100_000];
    let d = stub.bundle(&[("prod", site("other", "local"))], &[&art]);
    let path = format!("/v1/link/artifacts/sha256:{}", sha256(&art));
    stub.fault(&path, Fault::StallAfter(1000, Duration::from_millis(900)));
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R70", &d).await;
    until("a temporary file", Duration::from_secs(5), || {
        (!node.temp_files().is_empty()).then_some(())
    })
    .await;
    stub.kick().await;
    stub.hello(2).await;
    // Abandoned: no answer, not counted, no temporary file.
    assert!(
        !stub
            .messages("config_result")
            .iter()
            .any(|m| m["reply_to"] == "01JF8Z3W5V9Q4H2N6M7K8P0R70")
    );
    assert!(node.temp_files().is_empty(), "{:?}", node.temp_files());
    assert!(node.origin(Kind::Site, "other").is_none());
    // The control plane offers it again on the new link.
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R71", &d).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R71").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert_eq!(metric(&node, "activated"), 1);
    assert_eq!(node.verdict().await, Action::Allow);
    node.stop().await;
}

fn gated() -> Vec<(&'static str, Value)> {
    vec![
        (
            "prod",
            json!({"kind": "EngineConfig", "name": "g", "engine": "gate", "spec": {}}),
        ),
        ("prod", policy("gp", "g")),
        ("prod", site("gs", "gp")),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_activation_cut_off_by_a_link_break_is_still_recorded() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    stub.hello(1).await;
    let d = stub.bundle(&gated(), &[]);
    node.gate.close();
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R80", &d).await;
    until("the activation", Duration::from_secs(5), || {
        (node.gate.builds() > 0).then_some(())
    })
    .await;
    // The link drops while the activation runs, and stays down until it
    // has finished.
    stub.refuse_link(true);
    stub.kick().await;
    until("the link down", Duration::from_secs(5), || {
        (node.status()["state"] != "connected").then_some(())
    })
    .await;
    node.gate.open();
    until("delivery.json", Duration::from_secs(5), || {
        let b = std::fs::read(node.state_file()).ok()?;
        let v: Value = serde_json::from_slice(&b).ok()?;
        (v["digest"] == d).then_some(())
    })
    .await;
    assert_eq!(node.origin(Kind::Site, "gs"), Some(json!("control_plane")));
    // Memory agrees with the file: Status, then the next hello.
    until("Status delivery", Duration::from_secs(5), || {
        (node.status()["delivery"]["digest"] == d).then_some(())
    })
    .await;
    stub.refuse_link(false);
    let hello = stub.hello(2).await;
    assert_eq!(hello["body"]["delivery"]["digest"], d, "{hello}");
    assert!(
        !stub
            .messages("config_result")
            .iter()
            .any(|m| m["reply_to"] == "01JF8Z3W5V9Q4H2N6M7K8P0R80")
    );
    let fetched = stub.fetches("/v1/link/bundles/").len();
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R81", &d).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R81").await;
    assert_eq!(r["outcome"], "unchanged", "{r}");
    assert_eq!(stub.fetches("/v1/link/bundles/").len(), fetched);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offers_during_an_activation_wait_and_only_the_newest_runs() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.apply(&[
        engine("pass", "pass"),
        policy("local", "pass"),
        site("default", "local"),
    ]);
    node.connected().await;
    let a = stub.bundle(&gated(), &[]);
    let b = stub.bundle(&[("prod", site("b", "local"))], &[]);
    let c = stub.bundle(&[("prod", site("c", "local"))], &[]);
    node.gate.close();
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R90", &a).await;
    until("the activation", Duration::from_secs(5), || {
        (node.gate.builds() > 0).then_some(())
    })
    .await;
    // b waits for the activation; c replaces it while waiting.
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R91", &b).await;
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0R92", &c).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R91").await;
    assert_eq!(r["outcome"], "superseded", "{r}");
    // The activation is not superseded, and nothing was fetched for b.
    assert!(
        !stub
            .messages("config_result")
            .iter()
            .any(|m| m["reply_to"] == "01JF8Z3W5V9Q4H2N6M7K8P0R90")
    );
    assert!(stub.fetches(&format!("/v1/link/bundles/{b}")).is_empty());
    node.gate.open();
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R90").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0R92").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert_eq!(node.origin(Kind::Site, "c"), Some(json!("control_plane")));
    assert!(node.origin(Kind::Site, "b").is_none());
    assert!(node.origin(Kind::Site, "gs").is_none());
    assert_eq!(node.status()["delivery"]["digest"], c);
    assert_eq!(metric(&node, "superseded"), 1);
    assert_eq!(metric(&node, "activated"), 2);
    node.stop().await;
}

/// An `ml` EngineConfig that references a delivered model bundle by
/// digest. When the artifact is lost, a start repair (#170) leaves the
/// delivered resources out: the delivery is then reported as none, and
/// the same offer is fetched and activated again rather than answered
/// unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivered_model_bundle_is_used_and_restored_after_a_start_repair() {
    let stub = Stub::start().await;
    let node = Node::start(Node::config(&stub), timings()).await;
    node.connected().await;
    stub.hello(1).await;
    let tiny = tiny_bundle();
    assert_eq!(sha256(&tiny), TINY);
    let d = stub.bundle(
        &[
            (
                "prod",
                json!({"kind": "EngineConfig", "name": "m", "engine": "ml",
                       "spec": {"model": format!("sha256:{TINY}"), "runtime": {"workers": 1}}}),
            ),
            ("prod", policy("mp", "m")),
            ("prod", site("default", "mp")),
        ],
        &[&tiny],
    );
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0RA0", &d).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0RA0").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert!(
        node.manager()
            .engines()
            .iter()
            .any(|(c, k, _)| c == "m" && *k == "ml")
    );
    node.verdict().await;
    let stored = node.config.state_dir.join("artifacts").join(TINY);
    assert!(stored.is_file());

    // The artifact is lost; the start leaves the delivered resources out.
    let mut node = node;
    node.halt().await;
    std::fs::remove_file(&stored).unwrap();
    let node = node.restart().await;
    node.connected().await;
    assert!(node.origin(Kind::EngineConfig, "m").is_none());
    let hello = stub.hello(2).await;
    assert!(hello["body"]["delivery"].is_null(), "{hello}");
    assert!(node.status()["delivery"].is_null());
    assert!(node.state_file().is_file());

    // The same offer is fetched and activated again.
    stub.offer("01JF8Z3W5V9Q4H2N6M7K8P0RA1", &d).await;
    let r = stub.result("01JF8Z3W5V9Q4H2N6M7K8P0RA1").await;
    assert_eq!(r["outcome"], "activated", "{r}");
    assert!(stored.is_file());
    assert_eq!(
        node.origin(Kind::EngineConfig, "m"),
        Some(json!("control_plane"))
    );
    assert_eq!(node.status()["delivery"]["digest"], d);
    node.verdict().await;
    node.stop().await;
}
