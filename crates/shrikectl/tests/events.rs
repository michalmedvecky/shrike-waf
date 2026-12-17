//! `shrikectl events ...` against a real daemon (in-process `shriked` with
//! the `noop` engine, an event store and the admin API on an ephemeral
//! loopback port), fed by a scripted connector.
//!
//! The canary test (ai-skill.md section 6, option B): requests carry
//! unique strings in every place a client or the application controls
//! (method, path segments, query names and values, header names and
//! values, user agent, cookie, form and JSON field names and values,
//! client and peer addresses). Every `events` command is run with
//! `--output redacted`, and no canary may appear in stdout or stderr.
//! The same commands with `--output json` must show the canaries, so the
//! test cannot pass because the seeding failed.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use shrike_proto::{
    self as proto, Decoded, Frame, Headers, Hello, HttpVersion, Payload, ReqBody, ReqHeaders,
};
use shriked::events::Events;
use shriked::resource::Resource;
use shriked::{Daemon, DaemonConfig, Options, Registry, api};

/// The noop engine passes, but reports a finding (score 0.6) on every
/// field whose value holds the marker, in both request phases.
const DEFAULTS: [&str; 3] = [
    "kind: EngineConfig\nname: e\nengine: noop\nspec: {verdict: pass, score: 0.6, marker: zqmarkzq, phases: [request_headers, request_body]}\n",
    "kind: Policy\nname: default\nengines:\n  - {config: e, mode: detect}\n",
    "kind: Site\nname: default\npolicy: default\n",
];

/// Strings only a client or the application put into the events.
/// Compared without regard to case (header names are folded).
const CANARIES: &[&str] = &[
    "zqmarkzq",
    "cnrymethq",
    "cnrypathseg",
    "a1b2c3d4e5f6g7h8i9j0",
    "cnryqname",
    "cnryqval",
    "x-cnryhdrname",
    "cnryhdrval",
    "cnryua",
    "cnrycookiename",
    "cnrycookieval",
    "cnryformname",
    "cnryformval",
    "cnryjsonpath",
    "cnryjsonname",
    "cnryjsonval",
    "198.51.100.77",
    "50077",
    "192.0.2.99",
    "40099",
];

/// Field names the seeded findings are on (header names folded), whose
/// hashes end the derived exception names: the first 4 bytes of their
/// SHA-256, as shriked derives them. A short name could be found from its
/// hash, so the hashes are canaries too (see [`canaries`]).
const SEEDED_FIELD_NAMES: &[&str] = &[
    "cnryqname",
    "x-cnryhdrname",
    "cnrycookiename",
    "cnryformname",
];

/// [`CANARIES`] and the hex hash of every [`SEEDED_FIELD_NAMES`] entry.
fn canaries() -> Vec<String> {
    use sha2::{Digest, Sha256};
    let hashes = SEEDED_FIELD_NAMES.iter().map(|n| {
        Sha256::digest(n.as_bytes())[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    });
    CANARIES
        .iter()
        .map(|c| (*c).to_owned())
        .chain(hashes)
        .collect()
}

/// Canaries the stored event may legitimately not hold at all (C7
/// redacts the `Cookie` value before storing), so they are not required
/// in the full view.
const MAY_BE_STORED_REDACTED: &[&str] = &["cnrycookieval"];

struct Shriked {
    rt: tokio::runtime::Runtime,
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
    events: Events,
    socket: PathBuf,
    dir: PathBuf,
    endpoint: String,
    token_file: PathBuf,
}

fn testdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from("/tmp").join(format!(
        "shrikectl-ev-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

impl Shriked {
    fn start() -> Shriked {
        let dir = testdir();
        let mut config = DaemonConfig::default();
        config.connector.socket = dir.join("s.sock");
        config.resources_dir = dir.join("resources");
        config.state_dir = dir.join("state");
        config.instance.name = "test".into();
        config.api.listen = "127.0.0.1:0".parse().unwrap();
        config.api.token_file = dir.join("api-token");
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (daemon, server, events) = rt.block_on(async {
            let events = Events::start(&config);
            let options = Options {
                registry: Registry::builtin(),
                defaults: DEFAULTS
                    .iter()
                    .map(|t| Resource::from_yaml(t, 1).unwrap())
                    .collect(),
                sink: events.sink(),
                ..Options::default()
            };
            let daemon = Daemon::start(&config, options).await.unwrap();
            let server =
                api::start_with(&config, &daemon, Some(events.clone()), dir.join("builtin"))
                    .await
                    .unwrap();
            (daemon, server, events)
        });
        let endpoint = format!("http://{}", server.local_addr());
        Shriked {
            rt,
            daemon: Some(daemon),
            server: Some(server),
            events,
            socket: config.connector.socket.clone(),
            token_file: config.api.token_file.clone(),
            dir,
            endpoint,
        }
    }

    /// `PUT path` with a JSON body on the admin API; the status code.
    fn put(&self, path: &str, body: &Value) -> u16 {
        let addr = self.endpoint.trim_start_matches("http://");
        let token = std::fs::read_to_string(&self.token_file).unwrap();
        let body = body.to_string();
        let mut s = TcpStream::connect(addr).unwrap();
        write!(
            s,
            "PUT {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            token.trim(),
            body.len()
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp[9..12].parse().unwrap()
    }

    /// A `shriked.yaml` that points at this daemon.
    fn config_file(&self) -> PathBuf {
        let path = self.dir.join("shriked.yaml");
        let addr = self.endpoint.trim_start_matches("http://");
        std::fs::write(
            &path,
            format!(
                "instance: {{name: test}}\napi:\n  listen: '{addr}'\n  token_file: {}\n",
                self.token_file.display()
            ),
        )
        .unwrap();
        path
    }
}

impl Drop for Shriked {
    fn drop(&mut self) {
        let (server, daemon) = (self.server.take(), self.daemon.take());
        self.rt.block_on(async {
            if let Some(s) = server {
                s.stop().await;
            }
            if let Some(d) = daemon {
                d.stop().await;
            }
        });
        self.events.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// --- A scripted connector ----------------------------------------------------

fn encode(frame: &Frame<'_>) -> Vec<u8> {
    let mut buf = vec![0; frame.encoded_len().unwrap()];
    frame.encode(&mut buf).unwrap();
    buf
}

struct Connector {
    io: UnixStream,
    buf: Vec<u8>,
}

impl Connector {
    fn connect(path: &Path) -> Connector {
        let io = UnixStream::connect(path).unwrap();
        io.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut c = Connector {
            io,
            buf: Vec::new(),
        };
        c.send(&encode(&Frame {
            stream_id: 0,
            payload: Payload::Hello(Hello {
                version: 1,
                connector_kind: b"test",
                connector_version: b"0.0.0",
                server_version: b"none",
                pid: std::process::id(),
            }),
        }));
        assert_eq!(c.recv(), None);
        c
    }

    fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).unwrap();
    }

    /// The next frame: `None` for HELLO_ACK, the action of a VERDICT.
    fn recv(&mut self) -> Option<proto::Action> {
        loop {
            if let Decoded::Complete { frame, len } = proto::decode(&self.buf).unwrap() {
                let got = match frame.payload {
                    Payload::HelloAck(_) => None,
                    Payload::Verdict(v) => Some(v.action),
                    other => panic!("unexpected frame: {other:?}"),
                };
                self.buf.drain(..len);
                return got;
            }
            let mut chunk = [0u8; 4096];
            let n = self.io.read(&mut chunk).unwrap();
            assert!(n > 0, "the daemon closed the connection");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// One request from 198.51.100.77:50077 through 192.0.2.99:40099,
    /// with a body sent when the daemon asks for it.
    fn request(
        &mut self,
        stream: u64,
        method: &[u8],
        target: &[u8],
        headers: &[(&[u8], &[u8])],
        body: &[u8],
    ) {
        let mut pairs: Vec<(&[u8], &[u8])> = vec![(b"Host", b"example.com")];
        pairs.extend_from_slice(headers);
        self.send(&encode(&Frame {
            stream_id: stream,
            payload: Payload::ReqHeaders(ReqHeaders {
                no_body: body.is_empty(),
                tls: false,
                site: b"default",
                peer: Some("192.0.2.99:40099".parse().unwrap()),
                client: Some("198.51.100.77:50077".parse().unwrap()),
                server_port: 443,
                http_version: HttpVersion::Http11,
                method,
                target,
                content_length: Some(body.len() as u64),
                headers: Headers::from_pairs(&pairs),
            }),
        }));
        let mut v = self.recv();
        if v == Some(proto::Action::NeedBody) {
            self.send(&encode(&Frame {
                stream_id: stream,
                payload: Payload::ReqBody(ReqBody {
                    last: true,
                    truncated: false,
                    data: body,
                }),
            }));
            v = self.recv();
        }
        assert_eq!(v, Some(proto::Action::Allow));
    }
}

/// Sends the canary requests and waits until their events are stored.
fn seed(d: &Shriked) {
    let mut c = Connector::connect(&d.socket);
    c.request(
        1,
        b"CNRYMETHQ",
        b"/users/cnrypathseg/a1B2c3D4e5F6g7H8i9J0?cnryqname=zqmarkzq-cnryqval",
        &[
            (b"X-Cnryhdrname", b"zqmarkzq-cnryhdrval"),
            (b"User-Agent", b"cnryua-zqmarkzq"),
            (b"Cookie", b"cnrycookiename=zqmarkzq-cnrycookieval"),
            (b"Content-Type", b"application/x-www-form-urlencoded"),
        ],
        b"cnryformname=zqmarkzq-cnryformval",
    );
    c.request(
        3,
        b"POST",
        b"/api/cnryjsonpath",
        &[(b"Content-Type", b"application/json")],
        br#"{"cnryjsonname":"zqmarkzq cnryjsonval"}"#,
    );
    assert!(d.events.flush(Duration::from_secs(10)));
}

// --- Running shrikectl -------------------------------------------------------

struct Run {
    code: i32,
    out: String,
    err: String,
}

/// Runs `shrikectl` in-process with no environment and `config` as its
/// `shriked.yaml`.
fn run(args: &[&str], config: &Path) -> Run {
    let host = shrikectl::Host {
        env: Box::new(|_| None),
        config_path: config.to_owned(),
    };
    let args = std::iter::once("shrikectl")
        .chain(args.iter().copied())
        .map(OsString::from);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = shrikectl::run(args, &host, &mut out, &mut err);
    Run {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

/// Runs a redacted command and fails on any canary in its output.
fn redacted(args: &[&str], config: &Path) -> Run {
    let mut full = vec!["--output", "redacted"];
    full.extend_from_slice(args);
    let r = run(&full, config);
    let seen = format!("{}\n{}", r.out, r.err).to_lowercase();
    for canary in canaries() {
        assert!(
            !seen.contains(&canary),
            "{args:?} leaked {canary}:\nstdout: {}\nstderr: {}",
            r.out,
            r.err
        );
    }
    if r.code == 0 {
        let v: Value = serde_json::from_str(&r.out).unwrap();
        assert_eq!(v["redacted"], true, "{}", r.out);
    }
    r
}

fn json(args: &[&str], config: &Path) -> Value {
    let mut full = vec!["--output", "json"];
    full.extend_from_slice(args);
    let r = run(&full, config);
    assert_eq!(r.code, 0, "{args:?}: {}", r.err);
    serde_json::from_str(&r.out).unwrap()
}

#[test]
fn redacted_events_carry_no_canary() {
    let d = Shriked::start();
    seed(&d);
    let cfg = d.config_file();
    let cfg = cfg.as_path();

    // The full views hold the canaries, so the seeding worked (the human
    // view of `show` decodes the body).
    let page = json(&["events", "list"], cfg);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{page}");
    let ids: Vec<String> = items
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    let first = items
        .iter()
        .find(|e| e["target"].as_str().unwrap().contains("cnrypathseg"))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut full = page.to_string();
    for id in &ids {
        full.push_str(&json(&["events", "show", id], cfg).to_string());
        full.push_str(&run(&["events", "show", id], cfg).out);
    }
    let label = json(&["events", "label", &first, "legit", "--dry-run"], cfg);
    full.push_str(&label.to_string());
    let full = full.to_lowercase();
    for canary in canaries() {
        assert!(
            full.contains(&canary) || MAY_BE_STORED_REDACTED.contains(&canary.as_str()),
            "seeding failed: {canary} is not in the full view"
        );
    }

    // list: every filter, a page of one with a cursor, the next page.
    let r = redacted(&["events", "list"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert_eq!(v["items"][0]["decisions"][0]["config"], "e");
    let r = redacted(
        &[
            "events",
            "list",
            "--since",
            "1h",
            "--site",
            "default",
            "--action",
            "allow",
            "--engine",
            "noop",
            "--reason",
            "noop.pass",
            "--min-score",
            "0.5",
            "--label",
            "none",
            "--client",
            "198.51.100.0/24",
            "--path",
            "/",
            "--limit",
            "1",
        ],
        cfg,
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    let cursor = v["next_cursor"].as_str().unwrap().to_owned();
    let r = redacted(
        &[
            "events",
            "list",
            "--since",
            "1h",
            "--site",
            "default",
            "--action",
            "allow",
            "--engine",
            "noop",
            "--reason",
            "noop.pass",
            "--min-score",
            "0.5",
            "--label",
            "none",
            "--client",
            "198.51.100.0/24",
            "--path",
            "/",
            "--limit",
            "1",
            "--cursor",
            &cursor,
        ],
        cfg,
    );
    assert_eq!(r.code, 0, "{}", r.err);

    // show
    for id in &ids {
        let r = redacted(&["events", "show", id], cfg);
        assert_eq!(r.code, 0, "{}", r.err);
        let v: Value = serde_json::from_str(&r.out).unwrap();
        assert_eq!(v["id"], id.as_str());
        let findings: Vec<&Value> = v["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|d| d["decision"]["findings"].as_array().unwrap())
            .collect();
        assert!(!findings.is_empty(), "{v}");
        for f in findings {
            assert!(f["field"]["kind"].is_string(), "{v}");
            assert_eq!(f["field"].as_object().unwrap().len(), 1, "{v}");
        }
    }

    // summary, by every dimension the API has.
    for dim in ["reason", "path", "client", "site"] {
        let r = redacted(&["events", "summary", "--group-by", dim], cfg);
        assert_eq!(r.code, 0, "{dim}: {}", r.err);
        let v: Value = serde_json::from_str(&r.out).unwrap();
        assert_eq!(v["total"], 2);
        assert_eq!(v["groups"][0]["row"], 1, "{v}");
        let keyed = v["groups"][0].get("key").is_some();
        assert_eq!(keyed, dim == "reason" || dim == "site", "{dim}: {v}");
    }

    // label: a dry run, legit with exceptions (the path and field
    // canaries are in them), the undo, attack, legit without exceptions.
    let r = redacted(&["events", "label", &first, "legit", "--dry-run"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    let r = redacted(&["events", "label", &first, "legit"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["exception_outcome"], "created", "{v}");
    let exceptions = v["exceptions"].as_array().unwrap();
    assert_eq!(exceptions.len(), SEEDED_FIELD_NAMES.len() + 1, "{v}");
    for e in exceptions {
        assert_eq!(e["match"]["path"]["value"], "{path}", "{v}");
        assert_eq!(e["match"]["field"]["name"], "{name}", "{v}");
        assert!(e["name"].as_str().unwrap().ends_with("-{h}"), "{v}");
        assert!(e.get("reason").is_none() && e["match"].get("method").is_none());
    }
    let changes = v["changes"].as_array().unwrap();
    assert_eq!(changes.len(), exceptions.len(), "{v}");
    for c in changes {
        assert!(c["name"].as_str().unwrap().ends_with("-{h}"), "{v}");
    }
    // The operator edits one exception; the undo keeps it (kept_exceptions)
    // and deletes the others.
    let mut own = label["exceptions"][0].clone();
    own["reason"] = "edited by hand".into();
    let path = format!("/v1/exceptions/{}", own["name"].as_str().unwrap());
    assert_eq!(d.put(&path, &own), 200);
    let r = redacted(&["events", "label", &first, "none"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(&r.out).unwrap();
    let kept = v["kept_exceptions"].as_array().unwrap();
    assert_eq!(kept.len(), 1, "{v}");
    assert!(kept[0].as_str().unwrap().ends_with("-{h}"), "{v}");
    let changes = v["changes"].as_array().unwrap();
    assert_eq!(changes.len(), exceptions.len() - 1, "{v}");
    for c in changes {
        assert_eq!(c["operation"], "deleted", "{v}");
        assert!(c["name"].as_str().unwrap().ends_with("-{h}"), "{v}");
    }
    for args in [
        &["events", "label", &ids[1], "attack"][..],
        &[
            "events",
            "label",
            &ids[1],
            "legit",
            "--create-exception=false",
        ],
        &["events", "label", &ids[1], "none", "--yes"],
    ] {
        let r = redacted(args, cfg);
        assert_eq!(r.code, 0, "{args:?}: {}", r.err);
    }

    // Errors carry no canary either.
    let r = redacted(&["events", "show", "01JDZ3K7Q4R8S6T2V9W5X1Y0AB"], cfg);
    assert_eq!(r.code, 1);
    let r = redacted(&["events", "list", "--cursor", "bogus"], cfg);
    assert_eq!(r.code, 1);
}

/// A response `shrikectl` cannot decode quotes the response in the
/// decoder's error; `--output redacted` must not print it.
#[test]
fn redacted_decode_error_carries_no_canary() {
    let dir = testdir();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).unwrap();
        let body = r#"{"items": "cnryqname", "next_cursor": 1}"#;
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let token = dir.join("api-token");
    std::fs::write(&token, "t").unwrap();
    let cfg = dir.join("shriked.yaml");
    std::fs::write(
        &cfg,
        format!(
            "instance: {{name: test}}\napi:\n  listen: '{addr}'\n  token_file: {}\n",
            token.display()
        ),
    )
    .unwrap();
    let r = redacted(&["events", "list"], &cfg);
    server.join().unwrap();
    assert_eq!(r.code, 1, "{}", r.err);
    let v: Value = serde_json::from_str(&r.err).unwrap();
    assert_eq!(v["type"], "urn:shrike:problem:unexpected-response", "{v}");
    assert_eq!(v["detail"], "{detail}", "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn human_views() {
    let d = Shriked::start();
    seed(&d);
    let cfg = d.config_file();
    let cfg = cfg.as_path();

    let r = run(&["events", "list", "--since", "1h", "--limit", "1"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    let lines: Vec<&str> = r.out.lines().collect();
    assert!(
        lines[0].starts_with("TIME") && lines[0].ends_with("TARGET"),
        "{}",
        r.out
    );
    assert!(lines[1].contains("noop.pass  0.60"), "{}", r.out);
    let more = lines.last().unwrap();
    assert!(
        more.starts_with("more: shrikectl events list --since 1h --limit 1 --cursor "),
        "{}",
        r.out
    );
    // The printed command reads the next page.
    let next: Vec<&str> = more["more: shrikectl ".len()..].split(' ').collect();
    let r2 = run(&next, cfg);
    assert_eq!(r2.code, 0, "{}", r2.err);
    assert!(!r2.out.contains("more:"), "{}", r2.out);

    let page = json(&["events", "list"], cfg);
    let id = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["target"].as_str().unwrap().contains("cnrypathseg"))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let r = run(&["events", "show", &id], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(&format!("id        {id}\n")), "{}", r.out);
    assert!(
        r.out.contains("client    198.51.100.77:50077\n"),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("request   CNRYMETHQ /users/cnrypathseg/"),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("  e (noop, detect, request_headers, "),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("X-Cnryhdrname: zqmarkzq-cnryhdrval"),
        "{}",
        r.out
    );

    let r = run(&["events", "summary", "--group-by", "path"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with("ROW  PATH"), "{}", r.out);
    assert!(r.out.contains("total 2 events from "), "{}", r.out);

    let r = run(&["events", "label", &id, "legit"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.starts_with(&format!(
            "event {id} labelled legit\nexception created: event-"
        )),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("  site default, CNRYMETHQ /users/cnrypathseg/a1B2c3D4e5F6g7H8i9J0 exact, field query cnryqname, exclude_field from e\n"),
        "{}",
        r.out
    );
    assert!(
        r.out.ends_with(&format!(
            "undo: shrikectl events label {id} none\n  (none clears the label; it does not \
                 restore an earlier attack label)\n"
        )),
        "{}",
        r.out
    );
    let r = run(&["events", "label", &id, "none"], cfg);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("exception removed: event-"), "{}", r.out);
    assert!(!r.out.contains("undo:"), "{}", r.out);

    let r = run(&["events", "show", "01JDZ3K7Q4R8S6T2V9W5X1Y0AB"], cfg);
    assert_eq!(r.code, 1);
    assert!(r.err.starts_with("error: "), "{}", r.err);
    let r = run(&["events", "summary", "--group-by", "field"], cfg);
    assert_eq!(r.code, 2);
    let r = run(&["events", "label", &id, "maybe"], cfg);
    assert_eq!(r.code, 2);
}
