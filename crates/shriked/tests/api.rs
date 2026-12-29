//! Contract tests of the admin API (W6, and the event operations of W7b in
//! `event_endpoints`), against a daemon with the `noop` engine and an event
//! store. Each response is checked against `openapi.yaml` (status, media
//! type, required headers, body schema) by `contract.rs`, and the tests
//! fail if an operation was never exercised.

mod common;
mod contract;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Connector, In, testdir};
use contract::{Contract, Resp};
use serde_json::{Value, json};
use shrike_proto::Action;
use shriked::config::ApiAuth;
use shriked::events::Events;
use shriked::resource::Resource;
use shriked::{Daemon, DaemonConfig, Options, Registry, api};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The three defaults of spec 6.3 with the `noop` engine in place of
/// `ml`: an engine that would block, in detect mode.
const DEFAULTS: [&str; 3] = [
    "kind: EngineConfig\nname: e\nengine: noop\nspec: {verdict: block}\n",
    "kind: Policy\nname: default\nengines:\n  - {config: e, mode: detect}\n",
    "kind: Site\nname: default\npolicy: default\n",
];

/// SHA-256 of `testdata/model-bundle/valid/tiny.swm`, packaged in the tests
/// as `builtin:general`.
const TINY: &str = "9d902d8b716be03297c7c7dc8f8f2fe270952e1997383fd779fc0214134c032c";

fn tiny_bundle() -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/model-bundle/valid/tiny.swm"),
    )
    .unwrap()
}

struct Env {
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
    events: Events,
    config: DaemonConfig,
    dir: PathBuf,
    api: Api,
}

impl Env {
    async fn start(tweak: impl FnOnce(&mut DaemonConfig)) -> Env {
        let dir = testdir();
        let mut config = DaemonConfig::default();
        config.connector.socket = dir.join("s.sock");
        config.resources_dir = dir.join("resources");
        config.state_dir = dir.join("state");
        config.instance.name = "test".into();
        config.instance.labels.insert("env".into(), "ci".into());
        config.api.listen = "127.0.0.1:0".parse().unwrap();
        config.api.token_file = dir.join("etc").join("api-token");
        tweak(&mut config);
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        std::fs::write(
            config.resources_dir.join("edge.yaml"),
            "kind: Site\nname: edge\npolicy: default\n",
        )
        .unwrap();
        let builtin = dir.join("builtin");
        std::fs::create_dir_all(&builtin).unwrap();
        // Packaged as the release does (C9): the bundle and its digest in
        // the list next to the directory.
        std::fs::write(builtin.join("general"), tiny_bundle()).unwrap();
        std::fs::write(
            dir.join("builtin-artifacts.sha256"),
            format!("{TINY}  general\n"),
        )
        .unwrap();
        // The engines read the same packaged directory as the API.
        let store =
            shrike_api::artifacts::Artifacts::open(&config.state_dir.join("artifacts"), &builtin)
                .unwrap();
        let events = Events::start(&config);
        let options = Options {
            registry: Registry::builtin().with_artifacts(Arc::new(store)),
            defaults: DEFAULTS
                .iter()
                .map(|t| Resource::from_yaml(t, 1).unwrap())
                .collect(),
            sink: events.sink(),
            limits: common::test_limits(),
            ..Options::default()
        };
        let daemon = Daemon::start(&config, options).await.unwrap();
        let server = api::start_with(&config, &daemon, Some(events.clone()), builtin)
            .await
            .unwrap();
        let token = match config.api.auth {
            ApiAuth::Token => std::fs::read_to_string(&config.api.token_file)
                .unwrap()
                .trim()
                .to_owned(),
            ApiAuth::None => String::new(),
        };
        let api = Api {
            addr: server.local_addr(),
            token,
            contract: Arc::new(Contract::load()),
        };
        Env {
            daemon: Some(daemon),
            server: Some(server),
            events,
            config,
            dir,
            api,
        }
    }

    async fn stop(mut self) {
        if let Some(s) = self.server.take() {
            s.stop().await;
        }
        if let Some(d) = self.daemon.take() {
            d.stop().await;
        }
        let events = self.events.clone();
        let _ = tokio::task::spawn_blocking(move || events.shutdown(Duration::from_secs(5))).await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone)]
struct Api {
    addr: SocketAddr,
    token: String,
    contract: Arc<Contract>,
}

/// A request body: content type and bytes.
type Body<'a> = Option<(&'a str, Vec<u8>)>;

impl Api {
    /// Sends one request on a new connection, exactly as given.
    async fn raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Body<'_>,
    ) -> Resp {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        let bytes = match body {
            Some((ct, b)) => {
                req.push_str(&format!(
                    "Content-Type: {ct}\r\nContent-Length: {}\r\n",
                    b.len()
                ));
                b
            }
            None if method == "POST" || method == "PUT" || method == "PATCH" => {
                req.push_str("Content-Length: 0\r\n");
                Vec::new()
            }
            None => Vec::new(),
        };
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        // The server may answer before reading the whole body (413).
        let _ = s.write_all(&bytes).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out))
            .await
            .expect("response in time");
        parse_response(&out)
    }

    fn host(&self) -> String {
        self.addr.to_string()
    }

    /// A request with the right Host and token, checked against the
    /// contract.
    async fn req(&self, method: &str, path: &str, extra: &[(&str, &str)], body: Body<'_>) -> Resp {
        let host = self.host();
        let auth = format!("Bearer {}", self.token);
        let mut headers = vec![("Host", host.as_str()), ("Authorization", auth.as_str())];
        headers.extend_from_slice(extra);
        let r = self.raw(method, path, &headers, body).await;
        self.contract.check(method, path, &r);
        r
    }

    async fn get(&self, path: &str) -> Resp {
        self.req("GET", path, &[], None).await
    }

    async fn send(&self, method: &str, path: &str, body: &Value) -> Resp {
        self.send_with(method, path, &[], body).await
    }

    async fn send_with(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &Value,
    ) -> Resp {
        let bytes = serde_json::to_vec(body).unwrap();
        self.req(method, path, extra, Some(("application/json", bytes)))
            .await
    }
}

fn parse_response(raw: &[u8]) -> Resp {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header end in {:?}", String::from_utf8_lossy(raw)));
    let head = std::str::from_utf8(&raw[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let mut body = raw[end + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    if chunked {
        let mut out = Vec::new();
        let mut rest = &body[..];
        loop {
            let nl = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let n = usize::from_str_radix(std::str::from_utf8(&rest[..nl]).unwrap(), 16).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&rest[nl + 2..nl + 2 + n]);
            rest = &rest[nl + 4 + n..];
        }
        body = out;
    }
    Resp {
        status,
        headers,
        body,
    }
}

fn problem_type(r: &Resp) -> String {
    r.json()["type"]
        .as_str()
        .unwrap()
        .trim_start_matches("urn:shrike:problem:")
        .to_owned()
}

async fn verdict(c: &mut Connector, stream: u64, site: &str) -> Action {
    match c.get(stream, site).await {
        In::Verdict { action, .. } => action,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_operation_meets_the_contract() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();

    // --- Health, metrics, status, engines ---------------------------------
    let r = api
        .raw("GET", "/healthz", &[("Host", &api.host())], None)
        .await;
    api.contract.check("GET", "/healthz", &r);
    assert_eq!((r.status, r.text().as_str()), (200, "ok"));
    let r = api
        .raw("GET", "/metrics", &[("Host", &api.host())], None)
        .await;
    api.contract.check("GET", "/metrics", &r);
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let r = api
        .raw("GET", "/v1/status", &[("Host", &api.host())], None)
        .await;
    api.contract.check("GET", "/v1/status", &r);
    assert_eq!(r.status, 401);
    assert_eq!(r.header("www-authenticate"), Some("Bearer"));
    // The event routes too (authentication is central; a regression guard).
    let event = "/v1/events/01JDZ3K7Q4R8S6T2V9W5X1Y0AB";
    for (method, path, body) in [
        ("GET", "/v1/events".to_string(), None),
        ("GET", "/v1/events/summary?group_by=site".to_string(), None),
        ("GET", event.to_string(), None),
        (
            "POST",
            format!("{event}/label"),
            Some(("application/json", br#"{"label":"legit"}"#.to_vec())),
        ),
    ] {
        let r = api.raw(method, &path, &[("Host", &api.host())], body).await;
        api.contract.check(method, &path, &r);
        assert_eq!(r.status, 401, "{method} {path}");
    }

    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let r = api.get("/v1/status").await;
    assert_eq!(r.status, 200);
    let s = r.json();
    assert_eq!(s["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        s["instance"],
        json!({"name": "test", "labels": {"env": "ci"}})
    );
    assert_eq!(s["revision"], 1);
    assert_eq!(s["connectors"].as_array().unwrap().len(), 1);
    assert_eq!(s["connectors"][0]["kind"], "unix");
    assert_eq!(s["connectors"][0]["pid"], std::process::id());
    assert_eq!(
        s["engines"],
        json!([{"config": "e", "engine": "noop", "state": "ready", "phases": ["request_headers"]}])
    );

    let r = api.get("/v1/engines").await;
    let kinds: Vec<String> = r.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, ["ml", "noop", "rules"]);
    let r = api.get("/v1/engines/ml/schema").await;
    assert_eq!(r.json()["required"], json!(["model"]));
    let r = api.get("/v1/engines?limit=5000").await;
    assert_eq!(r.status, 400);
    assert_eq!(
        r.json()["detail"],
        "invalid query parameter limit: 5000 is above the maximum 1000"
    );
    assert_eq!(api.get("/v1/engines?cursor=nonsense").await.status, 400);
    assert_eq!(api.get("/v1/engines?colour=red").await.status, 400);
    let r = api.get("/v1/engines/noop/schema").await;
    assert_eq!(r.status, 200);
    assert!(r.json().is_object());
    assert_eq!(api.get("/v1/engines/nope/schema").await.status, 404);
    assert_eq!(api.get("/v1/engines/No-Pe/schema").await.status, 400);

    // --- Resources: read ---------------------------------------------------
    let r = api.get("/v1/sites").await;
    let names: Vec<String> = r.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["default", "edge"]);
    let r = api.get("/v1/sites/default").await;
    assert_eq!(
        r.json(),
        json!({"kind": "Site", "name": "default", "origin": "api", "policy": "default", "fail_mode": "open", "deadline_ms": 20})
    );
    assert!(r.header("etag").is_some());
    assert_eq!(api.get("/v1/sites/edge").await.json()["origin"], "file");
    assert_eq!(api.get("/v1/sites/Not_A_Name").await.status, 400);
    assert_eq!(api.get("/v1/sites/nope").await.status, 404);
    for path in ["/v1/policies", "/v1/engine-configs", "/v1/exceptions"] {
        assert_eq!(api.get(path).await.status, 200);
    }
    assert_eq!(api.get("/v1/policies/default").await.status, 200);
    assert_eq!(api.get("/v1/engine-configs/e").await.status, 200);

    // --- Resources: PUT ----------------------------------------------------
    let shop = json!({"kind": "Site", "name": "shop", "policy": "default"});
    let r = api
        .send_with("PUT", "/v1/sites/shop?dry_run=true", &[], &shop)
        .await;
    assert_eq!(r.status, 201);
    assert_eq!(
        r.json(),
        json!({"revision": 1, "dry_run": true, "changes": [{"kind": "Site", "name": "shop", "operation": "created"}]})
    );
    assert_eq!(api.get("/v1/sites/shop").await.status, 404);
    let r = api.send("PUT", "/v1/sites/shop", &shop).await;
    assert_eq!(r.status, 201);
    assert_eq!(r.json()["revision"], 2);
    let put_etag = r.header("etag").unwrap().to_owned();
    let got = api.get("/v1/sites/shop").await;
    assert_eq!(got.header("etag"), Some(put_etag.as_str()));
    // The same content again: no change, no revision, same ETag.
    let r = api.send("PUT", "/v1/sites/shop", &got.json()).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json(),
        json!({"revision": 2, "dry_run": false, "changes": []})
    );
    assert_eq!(r.header("etag"), Some(put_etag.as_str()));
    // Preconditions.
    let r = api
        .send_with("PUT", "/v1/sites/shop", &[("If-None-Match", "*")], &shop)
        .await;
    assert_eq!(
        (r.status, problem_type(&r).as_str()),
        (412, "precondition-failed")
    );
    assert_eq!(
        api.send_with(
            "PUT",
            "/v1/sites/shop",
            &[("If-None-Match", "\"x\"")],
            &shop
        )
        .await
        .status,
        400
    );
    let changed = json!({"kind": "Site", "name": "shop", "policy": "default", "deadline_ms": 50});
    let r = api
        .send_with(
            "PUT",
            "/v1/sites/shop",
            &[("If-Match", "\"stale\"")],
            &changed,
        )
        .await;
    assert_eq!(r.status, 412);
    let r = api
        .send_with(
            "PUT",
            "/v1/sites/shop",
            &[("If-Match", &put_etag)],
            &changed,
        )
        .await;
    assert_eq!(r.status, 200);
    assert_ne!(r.header("etag"), Some(put_etag.as_str()));
    let r = api
        .send_with(
            "PUT",
            "/v1/sites/other",
            &[("If-Match", "*")],
            &json!({"kind": "Site", "name": "other", "policy": "default"}),
        )
        .await;
    assert_eq!(r.status, 412);
    // Bad bodies.
    let r = api
        .send(
            "PUT",
            "/v1/sites/shop",
            &json!({"kind": "Site", "name": "shop", "policy": "default", "colour": "red"}),
        )
        .await;
    assert_eq!(r.status, 422);
    // The pointer names the key; the message says what is wrong (X7 M5).
    assert_eq!(r.json()["errors"][0]["path"], "/colour", "{}", r.text());
    assert_eq!(
        r.json()["errors"][0]["message"],
        "unknown key (known keys: kind, origin, control_plane, name, policy, fail_mode, deadline_ms)",
        "{}",
        r.text()
    );
    let r = api
        .send(
            "PUT",
            "/v1/sites/shop",
            &json!({"kind": "Site", "name": "shopx", "policy": "default"}),
        )
        .await;
    assert_eq!(
        (r.status, r.json()["errors"][0]["path"].as_str()),
        (422, Some("/name"))
    );
    let r = api
        .send(
            "PUT",
            "/v1/sites/shop",
            &json!({"kind": "Policy", "name": "shop", "engines": []}),
        )
        .await;
    assert_eq!(
        (r.status, r.json()["errors"][0]["path"].as_str()),
        (422, Some("/kind"))
    );
    let r = api
        .send(
            "PUT",
            "/v1/sites/shop",
            &json!({"kind": "Site", "name": "shop", "policy": "nowhere"}),
        )
        .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.json()["errors"][0]["path"], "/policy");
    let r = api
        .send(
            "PUT",
            "/v1/sites/shop",
            &json!({"kind": "Site", "name": "shop", "policy": "default", "fail_mode": "half"}),
        )
        .await;
    assert_eq!(r.status, 422);
    let r = api
        .req(
            "PUT",
            "/v1/sites/shop",
            &[],
            Some(("text/plain", b"{}".to_vec())),
        )
        .await;
    assert_eq!(r.status, 415);
    let r = api
        .req(
            "PUT",
            "/v1/sites/shop",
            &[],
            Some(("application/json", b"{not json".to_vec())),
        )
        .await;
    assert_eq!(r.status, 400);
    let big = vec![b' '; shrike_api::MAX_JSON_BYTES + 1];
    let r = api
        .req(
            "PUT",
            "/v1/sites/shop",
            &[],
            Some(("application/json", big)),
        )
        .await;
    assert_eq!(r.status, 413);
    // File-origin resources are read-only.
    let r = api
        .send(
            "PUT",
            "/v1/sites/edge",
            &json!({"kind": "Site", "name": "edge", "policy": "default"}),
        )
        .await;
    assert_eq!((r.status, problem_type(&r).as_str()), (409, "read-only"));
    assert!(r.json()["file"].as_str().unwrap().ends_with("edge.yaml"));
    let r = api.req("DELETE", "/v1/sites/edge", &[], None).await;
    assert_eq!((r.status, problem_type(&r).as_str()), (409, "read-only"));

    // --- Other kinds -------------------------------------------------------
    let r = api
        .send("PUT", "/v1/engine-configs/e2", &json!({"kind": "EngineConfig", "name": "e2", "engine": "noop", "spec": {"verdict": "pass"}}))
        .await;
    assert_eq!(r.status, 201);
    let r = api
        .send("PUT", "/v1/engine-configs/e3", &json!({"kind": "EngineConfig", "name": "e3", "engine": "noop", "spec": {"verdict": "maybe"}}))
        .await;
    assert_eq!(r.status, 422);
    assert!(
        r.json()["errors"][0]["path"]
            .as_str()
            .unwrap()
            .starts_with("/spec")
    );
    let r = api
        .send("PUT", "/v1/policies/p2", &json!({"kind": "Policy", "name": "p2", "engines": [{"config": "e2", "mode": "detect"}]}))
        .await;
    assert_eq!(r.status, 201);
    let ex = json!({"kind": "Exception", "name": "health", "site": "shop", "configs": ["e"],
        "match": {"path": {"kind": "prefix", "value": "/health/"}}, "action": "skip_engine"});
    let r = api.send("PUT", "/v1/exceptions/health", &ex).await;
    assert_eq!(r.status, 201);
    let r = api.get("/v1/exceptions/health").await;
    assert_eq!(r.json()["reason"], "");
    assert_eq!(
        api.get("/v1/exceptions").await.json()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // In use.
    let r = api.req("DELETE", "/v1/policies/default", &[], None).await;
    assert_eq!((r.status, problem_type(&r).as_str()), (409, "in-use"));
    assert!(
        r.json()["referrers"]
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "Site", "name": "default"}))
    );
    let r = api.req("DELETE", "/v1/engine-configs/e2", &[], None).await;
    assert_eq!(r.status, 409);
    // Deletes.
    let r = api
        .req("DELETE", "/v1/exceptions/health?dry_run=true", &[], None)
        .await;
    assert_eq!(r.json()["dry_run"], true);
    let r = api
        .req(
            "DELETE",
            "/v1/exceptions/health",
            &[("If-Match", "\"stale\"")],
            None,
        )
        .await;
    assert_eq!(r.status, 412);
    let etag = api
        .get("/v1/exceptions/health")
        .await
        .header("etag")
        .unwrap()
        .to_owned();
    let r = api
        .req(
            "DELETE",
            "/v1/exceptions/health",
            &[("If-Match", &etag)],
            None,
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json()["changes"],
        json!([{"kind": "Exception", "name": "health", "operation": "deleted"}])
    );
    assert_eq!(
        api.req("DELETE", "/v1/exceptions/health", &[], None)
            .await
            .status,
        404
    );
    assert_eq!(
        api.req("DELETE", "/v1/policies/p2", &[], None).await.status,
        200
    );
    assert_eq!(
        api.req("DELETE", "/v1/engine-configs/e2", &[], None)
            .await
            .status,
        200
    );
    assert_eq!(
        api.req("DELETE", "/v1/sites/shop", &[], None).await.status,
        200
    );

    // --- Spec 14.3 steps 5, 7, 8: block with one call, an invalid change
    // is rejected, roll back to revision 1 -----------------------------------
    assert_eq!(verdict(&mut c, 1, "default").await, Action::Allow);
    let pe = api
        .get("/v1/policies/default")
        .await
        .header("etag")
        .unwrap()
        .to_owned();
    let r = api
        .send_with(
            "PATCH",
            "/v1/policies/default/engines/e",
            &[("If-Match", &pe)],
            &json!({"mode": "block"}),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json()["changes"],
        json!([{"kind": "Policy", "name": "default", "operation": "updated"}])
    );
    let after = api.get("/v1/policies/default").await;
    assert_eq!(after.header("etag"), r.header("etag"));
    assert_eq!(
        after.json()["engines"],
        json!([{"config": "e", "mode": "block"}])
    );
    assert_eq!(verdict(&mut c, 2, "default").await, Action::Block);
    let r = api
        .send_with(
            "PATCH",
            "/v1/policies/default/engines/e",
            &[("If-Match", &pe)],
            &json!({"mode": "detect"}),
        )
        .await;
    assert_eq!(r.status, 412);
    let r = api
        .send(
            "PATCH",
            "/v1/policies/default/engines/ml-x",
            &json!({"mode": "detect"}),
        )
        .await;
    assert_eq!(r.status, 404);
    assert_eq!(
        r.json()["detail"],
        "Policy \"default\" has no entry for config \"ml-x\"; entries: e"
    );
    let r = api
        .send(
            "PATCH",
            "/v1/policies/default/engines/e",
            &json!({"mode": "loud"}),
        )
        .await;
    assert_eq!(r.status, 422);
    let r = api
        .send(
            "PATCH",
            "/v1/policies/default/engines/e",
            &json!({"mode": "block", "x": 1}),
        )
        .await;
    assert_eq!(
        (r.status, r.json()["errors"][0]["path"].as_str()),
        (422, Some("/x"))
    );
    assert_eq!(
        api.send(
            "PATCH",
            "/v1/policies/nope/engines/e",
            &json!({"mode": "block"})
        )
        .await
        .status,
        404
    );
    // An invalid change set: rejected, naming the error; blocking goes on.
    let r = api
        .send(
            "POST",
            "/v1/apply",
            &json!({"resources": [
            {"kind": "Site", "name": "a", "policy": "default"},
            {"kind": "Site", "name": "b", "policy": "missing"}]}),
        )
        .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.json()["errors"][0]["path"], "/resources/1/policy");
    assert_eq!(verdict(&mut c, 3, "default").await, Action::Block);
    // Roll back to revision 1.
    let r = api
        .req("POST", "/v1/revisions/1/rollback?dry_run=true", &[], None)
        .await;
    assert_eq!(r.json()["dry_run"], true);
    let r = api.req("POST", "/v1/revisions/1/rollback", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(verdict(&mut c, 4, "default").await, Action::Allow);
    assert_eq!(
        api.req("POST", "/v1/revisions/999/rollback", &[], None)
            .await
            .status,
        404
    );
    assert_eq!(
        api.req("POST", "/v1/revisions/0/rollback", &[], None)
            .await
            .status,
        400
    );

    // --- Apply -------------------------------------------------------------
    let set = json!({"resources": [
        {"kind": "EngineConfig", "name": "strict", "engine": "noop", "spec": {}},
        {"kind": "Policy", "name": "strict", "engines": [{"config": "strict", "mode": "block"}]},
        {"kind": "Site", "name": "shop", "policy": "strict"}]});
    let r = api.send("POST", "/v1/apply?dry_run=true", &set).await;
    assert_eq!(
        (r.status, r.json()["changes"].as_array().unwrap().len()),
        (200, 3)
    );
    let before = r.json()["revision"].clone();
    let r = api.send("POST", "/v1/apply", &set).await;
    assert_eq!(r.json()["revision"], before.as_u64().unwrap() + 1);
    let r = api.send("POST", "/v1/apply", &set).await;
    assert_eq!(r.json()["changes"], json!([]));
    let r = api
        .send(
            "POST",
            "/v1/apply",
            &json!({"resources": [shop.clone(), shop.clone()]}),
        )
        .await;
    assert_eq!(r.status, 422);
    assert_eq!(
        api.send("POST", "/v1/apply", &json!({"resources": []}))
            .await
            .status,
        422
    );
    assert_eq!(
        api.send("POST", "/v1/apply", &json!({"resources": [shop], "x": 1}))
            .await
            .status,
        422
    );
    let r = api
        .send(
            "POST",
            "/v1/apply",
            &json!({"resources": [{"kind": "Site", "name": "q", "policy": "default", "y": 2}]}),
        )
        .await;
    assert_eq!(r.json()["errors"][0]["path"], "/resources/0/y");
    let r = api
        .send(
            "POST",
            "/v1/apply",
            &json!({"resources": [{"kind": "Site", "name": "edge", "policy": "strict"}]}),
        )
        .await;
    assert_eq!(r.status, 409);

    // --- Reload ------------------------------------------------------------
    std::fs::write(
        env.config.resources_dir.join("edge.yaml"),
        "kind: Site\nname: edge\npolicy: strict\n",
    )
    .unwrap();
    let r = api.req("POST", "/v1/reload?dry_run=true", &[], None).await;
    assert_eq!(r.json()["dry_run"], true);
    let r = api.req("POST", "/v1/reload", &[], None).await;
    assert_eq!(
        r.json()["changes"],
        json!([{"kind": "Site", "name": "edge", "operation": "updated"}])
    );
    std::fs::write(
        env.config.resources_dir.join("edge.yaml"),
        "kind: Site\nname: edge\npolicy: gone\n",
    )
    .unwrap();
    let r = api.req("POST", "/v1/reload", &[], None).await;
    assert_eq!(r.status, 422);
    let e = &r.json()["errors"][0];
    assert!(e["file"].as_str().unwrap().ends_with("edge.yaml"), "{e}");
    assert_eq!(e["line"], 1);

    // --- Revisions ---------------------------------------------------------
    let r = api.get("/v1/revisions").await;
    let items = r.json()["items"].as_array().unwrap().clone();
    assert!(items.len() >= 5);
    assert!(items[0]["revision"].as_u64() > items[1]["revision"].as_u64());
    assert!(items[0].get("resources").is_none());
    let r = api.get("/v1/revisions?limit=2").await;
    let cursor = r.json()["next_cursor"].as_str().unwrap().to_owned();
    let r = api
        .get(&format!("/v1/revisions?limit=2&cursor={cursor}"))
        .await;
    assert_eq!(r.json()["items"][0]["revision"], items[2]["revision"]);
    let r = api.get("/v1/revisions/1").await;
    assert_eq!(r.json()["cause"], "start");
    assert_eq!(r.json()["resources"].as_array().unwrap().len(), 4);
    assert_eq!(api.get("/v1/revisions/0").await.status, 400);
    assert_eq!(api.get("/v1/revisions/999").await.status, 404);

    // --- Artifacts ---------------------------------------------------------
    let r = api.get("/v1/artifacts").await;
    assert_eq!(r.json()["items"][0]["ref"], "builtin:general");
    assert_eq!(r.json()["items"][0]["builtin"], true);
    let r = api
        .req(
            "POST",
            "/v1/artifacts",
            &[],
            Some(("application/octet-stream", b"foo".to_vec())),
        )
        .await;
    assert_eq!(r.status, 201);
    let foo = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
    assert_eq!(r.json()["ref"], foo);
    assert_eq!(r.json()["size_bytes"], 3);
    let r = api
        .req(
            "POST",
            "/v1/artifacts",
            &[],
            Some(("application/octet-stream", b"foo".to_vec())),
        )
        .await;
    assert_eq!(r.status, 200);
    let r = api
        .req(
            "POST",
            "/v1/artifacts",
            &[],
            Some(("application/json", b"{}".to_vec())),
        )
        .await;
    assert_eq!(r.status, 415);
    assert_eq!(
        api.get(&format!("/v1/artifacts/{foo}")).await.json()["revisions"],
        json!([])
    );
    assert_eq!(api.get("/v1/artifacts/builtin:general").await.status, 200);
    // Path segments are percent-decoded (C3): clients may encode the `:`.
    let encoded = foo.replace(':', "%3A");
    let r = api.get(&format!("/v1/artifacts/{encoded}")).await;
    assert_eq!((r.status, r.json()["ref"].clone()), (200, json!(foo)));
    assert_eq!(api.get("/v1/artifacts/builtin%3ageneral").await.status, 200);
    assert_eq!(api.get("/v1/sites/defaul%74").await.status, 200);
    for bad in [
        "/v1/sites/a%2Fb",
        "/v1/sites/a%zz",
        "/v1/sites/a%00",
        "/v1/sites/a%FF",
    ] {
        let r = api.get(bad).await;
        assert_eq!(
            (r.status, problem_type(&r).as_str()),
            (400, "bad-request"),
            "{bad}"
        );
    }
    assert_eq!(api.get("/v1/artifacts/sha256:abc").await.status, 400);
    assert_eq!(api.get("/v1/artifacts/builtin:nope").await.status, 404);
    let r = api
        .req("DELETE", "/v1/artifacts/builtin:general", &[], None)
        .await;
    assert_eq!((r.status, problem_type(&r).as_str()), (409, "read-only"));
    assert_eq!(
        api.req("DELETE", &format!("/v1/artifacts/{foo}"), &[], None)
            .await
            .status,
        204
    );
    assert_eq!(
        api.req("DELETE", &format!("/v1/artifacts/{foo}"), &[], None)
            .await
            .status,
        404
    );

    // --- Routing -----------------------------------------------------------
    let r = api.req("DELETE", "/v1/status", &[], None).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow"), Some("GET"));
    let r = api
        .raw(
            "GET",
            "/v1/nothing",
            &[
                ("Host", &api.host()),
                ("Authorization", &format!("Bearer {}", api.token)),
            ],
            None,
        )
        .await;
    assert_eq!((r.status, problem_type(&r).as_str()), (404, "not-found"));

    // --- Metrics after traffic ---------------------------------------------
    let r = api.get("/metrics").await;
    let text = r.text();
    for want in [
        "shrike_requests_total{site=\"default\",action=\"allow\"} 2\n",
        "shrike_requests_total{site=\"default\",action=\"block\"} 2\n",
        // A Site without traffic has its series from activation.
        "shrike_requests_total{site=\"edge\",action=\"allow\"} 0\n",
        "shrike_config_revision ",
        "shrike_build_info{version=\"",
        "shrike_connector_connections{kind=\"unix\"} 1\n",
        "shrike_connector_connections{kind=\"tcp\"} 0\n",
        "shrike_engine_health{engine=\"noop\",config=\"e\"} 2\n",
        "shrike_transaction_duration_seconds_bucket{site=\"default\",le=\"+Inf\"} 4\n",
        "shrike_engine_inspect_duration_seconds_count{engine=\"noop\",config=\"e\",phase=\"request_headers\"} 4\n",
        // Streams 1 and 4 ran in detect mode. Switching to block removed
        // the detect series; after the rollback it came back from zero
        // (C8 "Series of removed resources").
        "shrike_engine_decisions_total{site=\"default\",engine=\"noop\",config=\"e\",mode=\"detect\",verdict=\"block\"} 1\n",
        "shrike_streams_in_flight 0\n",
        "shrike_log_phase_dropped_total 0\n",
        "shrike_unknown_site_requests_total 0\n",
    ] {
        assert!(text.contains(want), "{want:?} missing from\n{text}");
    }
    // process_* only where /proc exists (C8).
    for name in [
        "process_cpu_seconds_total",
        "process_open_fds",
        "process_max_fds",
        "process_resident_memory_bytes",
        "process_virtual_memory_bytes",
        "process_start_time_seconds",
    ] {
        let line = format!("\n# TYPE {name} ");
        assert_eq!(
            text.contains(&line),
            cfg!(target_os = "linux"),
            "{name}\n{text}"
        );
    }
    // Rolled back to detect: the series of the block-mode Site is gone
    // once its transactions are done.
    assert!(
        !text.contains("mode=\"block\",verdict=\"block\"} 2"),
        "{text}"
    );

    // --- Every operation was exercised -------------------------------------
    let missing: Vec<_> = api
        .contract
        .operations()
        .difference(&api.contract.seen())
        // The event operations are exercised by `event_endpoints`.
        .filter(|(p, _)| !p.starts_with("/v1/events"))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "operations never exercised: {missing:?}"
    );
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgery_checks_and_rate_limit() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    let auth = format!("Bearer {}", api.token);
    let port = api.addr.port();
    // Origin is refused even with a valid token.
    let r = api
        .raw(
            "GET",
            "/v1/status",
            &[
                ("Host", &api.host()),
                ("Authorization", &auth),
                ("Origin", "http://evil.example"),
            ],
            None,
        )
        .await;
    api.contract.check("GET", "/v1/status", &r);
    assert_eq!(
        (r.status, problem_type(&r).as_str()),
        (403, "forbidden-origin")
    );
    // Host must be the listen address, localhost or [::1], with the port.
    for (host, ok) in [
        (format!("localhost:{port}"), true),
        (format!("LocalHost:{port}"), true),
        (format!("[::1]:{port}"), true),
        ("localhost".to_owned(), false),
        (format!("waf-01:{port}"), false),
        (format!("attacker.example:{port}"), false),
    ] {
        let r = api
            .raw(
                "GET",
                "/healthz",
                &[("Host", &host), ("Authorization", &auth)],
                None,
            )
            .await;
        assert_eq!(r.status == 200, ok, "{host}: {}", r.text());
    }
    let r = api.raw("GET", "/healthz", &[], None).await;
    assert_eq!(r.status, 403, "no Host");
    // Ten failed attempts are answered 401, then 429; a valid token is
    // never limited.
    let mut statuses = Vec::new();
    for _ in 0..12 {
        let r = api
            .raw(
                "GET",
                "/v1/status",
                &[("Host", &api.host()), ("Authorization", "Bearer wrong")],
                None,
            )
            .await;
        api.contract.check("GET", "/v1/status", &r);
        if r.status == 429 {
            assert_eq!(r.header("retry-after"), Some("1"));
        }
        statuses.push(r.status);
    }
    assert!(statuses[..5].iter().all(|s| *s == 401), "{statuses:?}");
    assert_eq!(statuses.last(), Some(&429), "{statuses:?}");
    let r = api
        .raw(
            "GET",
            "/v1/status",
            &[("Host", &api.host()), ("Authorization", &auth)],
            None,
        )
        .await;
    assert_eq!(r.status, 200);
    // The token file is private.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&env.config.api.token_file)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_none_and_private_metrics() {
    let env = Env::start(|c| {
        c.api.metrics_public = false;
    })
    .await;
    let api = env.api.clone();
    for path in ["/healthz", "/metrics"] {
        let r = api.raw("GET", path, &[("Host", &api.host())], None).await;
        api.contract.check("GET", path, &r);
        assert_eq!(r.status, 401, "{path}");
        assert_eq!(api.get(path).await.status, 200, "{path}");
    }
    env.stop().await;

    let env = Env::start(|c| c.api.auth = ApiAuth::None).await;
    let api = env.api.clone();
    let r = api
        .raw("GET", "/v1/status", &[("Host", &api.host())], None)
        .await;
    assert_eq!(r.status, 200);
    // A header that is sent is ignored.
    let r = api
        .raw(
            "GET",
            "/v1/status",
            &[("Host", &api.host()), ("Authorization", "Bearer anything")],
            None,
        )
        .await;
    assert_eq!(r.status, 200);
    assert!(
        !env.config.api.token_file.exists(),
        "no token file with auth none"
    );
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_is_refused_until_supported() {
    let dir = testdir();
    let mut config = DaemonConfig::default();
    config.connector.socket = dir.join("s.sock");
    config.resources_dir = dir.join("resources");
    config.state_dir = dir.join("state");
    config.api.listen = "127.0.0.1:0".parse().unwrap();
    config.api.token_file = dir.join("api-token");
    config.api.tls = Some(shriked::config::Tls {
        cert_file: "/c".into(),
        key_file: "/k".into(),
    });
    let options = Options {
        registry: Registry::builtin(),
        defaults: Vec::new(),
        sink: Arc::new(shriked::NoEvents),
        limits: common::test_limits(),
        ..Options::default()
    };
    let daemon = Daemon::start(&config, options).await.unwrap();
    let e = api::start(&config, &daemon, None).await.unwrap_err();
    assert!(e.contains("api.tls"), "{e}");
    daemon.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The event operations of C3 (W7b): list with every filter and the
/// cursor, get with its `ETag`, the summary by each dimension (including
/// `key_base64`), and labelling with exception creation (spec 7.3 point 4),
/// replacement, operator-owned exceptions and removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_endpoints() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    // A passing engine that reports a finding on every field holding the
    // marker: events are written for findings only.
    let r = api
        .send(
            "PUT",
            "/v1/engine-configs/e",
            &json!({"kind": "EngineConfig", "name": "e", "engine": "noop",
                    "spec": {"verdict": "pass", "score": 0.6, "marker": "SECRET-MARKER"}}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());

    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let mut ids = Vec::new();
    for stream in 1..=3 {
        match c.get(stream, "default").await {
            In::Verdict { action, id, .. } => {
                assert_eq!(action, Action::Allow);
                ids.push(id);
            }
            other => panic!("{other:?}"),
        }
    }
    // A clean request writes no event; a non-UTF-8 path with the marker
    // does (for the summary's key_base64).
    assert_eq!(
        c.get_target(4, "default", b"/clean").await.action(),
        Action::Allow
    );
    let edge = match c.get_target(5, "edge", b"/caf\xe9?x=SECRET-MARKER").await {
        In::Verdict { id, .. } => shrike_core::TransactionId::from_bytes(id).to_string(),
        other => panic!("{other:?}"),
    };
    assert!(env.events.flush(Duration::from_secs(10)));
    let ids: Vec<String> = ids
        .iter()
        .map(|id| shrike_core::TransactionId::from_bytes(*id).to_string())
        .collect();

    // --- List --------------------------------------------------------------
    let r = api.get("/v1/events").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let page = r.json();
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "{page}");
    assert_eq!(page["next_cursor"], Value::Null);
    // Newest first: by time, then id (ids within one millisecond are
    // random, so the order is checked, not assumed).
    let keys: Vec<(String, String)> = items
        .iter()
        .map(|e| {
            (
                e["time"].as_str().unwrap().into(),
                e["id"].as_str().unwrap().into(),
            )
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(keys, sorted);
    let newest = ids[2].clone();
    let first = ids[0].clone();
    let item = |id: &str| items.iter().find(|e| e["id"] == id).unwrap().clone();
    let e = item(&edge);
    assert_eq!(e["site"], "edge");
    assert!(e.get("target_base64").is_some(), "{e}");
    let e = item(&newest);
    assert!(e.get("headers").is_none() && e.get("body").is_none());
    assert_eq!(e["target"], "/index.html?q=SECRET-MARKER");
    assert_eq!(
        e["client"],
        json!({"address": "198.51.100.7", "port": 50001})
    );
    assert_eq!(
        e["decisions"][0]["decision"]["findings"][0]["field"],
        json!({"kind": "query", "name": "q"})
    );

    // Pages of one, newest first, until next_cursor is null.
    let mut seen = Vec::new();
    let mut path = "/v1/events?limit=1".to_owned();
    loop {
        let p = api.get(&path).await.json();
        seen.extend(
            p["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["id"].clone()),
        );
        match p["next_cursor"].as_str() {
            Some(c) => path = format!("/v1/events?limit=1&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(
        seen,
        items.iter().map(|e| e["id"].clone()).collect::<Vec<_>>()
    );
    // A cursor is valid only with the filters it was issued for.
    let p = api.get("/v1/events?limit=1").await.json();
    let cursor = p["next_cursor"].as_str().unwrap();
    let r = api
        .get(&format!("/v1/events?limit=1&site=default&cursor={cursor}"))
        .await;
    assert_eq!((r.status, problem_type(&r).as_str()), (400, "bad-request"));
    assert_eq!(api.get("/v1/events?cursor=nonsense").await.status, 400);
    assert_eq!(api.get("/v1/events?limit=1001").await.status, 400);
    assert_eq!(api.get("/v1/events?colour=red").await.status, 400);

    // Every filter, matching and not.
    let count = |p: &str| {
        let api = api.clone();
        let p = p.to_owned();
        async move {
            let r = api.get(&format!("/v1/events?{p}")).await;
            assert_eq!(r.status, 200, "{p}: {}", r.text());
            r.json()["items"].as_array().unwrap().len()
        }
    };
    for (q, n) in [
        ("site=default", 3),
        ("site=edge", 1),
        ("action=allow", 4),
        ("action=block", 0),
        ("engine=noop", 4),
        ("engine=ml", 0),
        ("reason=noop.pass", 4),
        ("reason=noop.block", 0),
        ("min_score=0.6", 4),
        ("min_score=0.7", 0),
        ("label=none", 4),
        ("label=legit", 0),
        ("client=198.51.100.7", 4),
        ("client=198.51.100.0/24", 4),
        ("client=203.0.113.0/24", 0),
        ("client=2001:db8::/32", 0),
        ("path=/index", 3),
        ("path=/caf%E9", 1),
        ("path=/other", 0),
        ("flag=would_block", 0),
        ("flag=unredacted", 0),
        ("config=e", 4),
        ("config=other", 0),
        ("flag=would_block&config=e", 0),
        ("since=1h", 4),
        (
            "since=2000-01-01T00:00:00Z&until=2000-01-02T00:00:00.000Z",
            0,
        ),
        ("until=1h", 0),
    ] {
        assert_eq!(count(q).await, n, "{q}");
    }
    for q in [
        "site=Not_A_Site",
        "action=deny",
        "engine=No",
        "reason=pass",
        "min_score=2",
        "label=maybe",
        "client=not-an-ip",
        "client=198.51.100.0/33",
        "flag=would_blok",
        "flag=",
        "config=Not_A_Name",
        "since=yesterday",
        "until=0h",
        "cursor=",
    ] {
        let r = api.get(&format!("/v1/events?{q}")).await;
        assert_eq!(
            (r.status, problem_type(&r).as_str()),
            (400, "bad-request"),
            "{q}"
        );
    }

    // --- Get ---------------------------------------------------------------
    let r = api.get(&format!("/v1/events/{newest}")).await;
    assert_eq!(r.status, 200);
    let etag = r.header("etag").unwrap().to_owned();
    let event = r.json();
    assert_eq!(event["id"], newest.as_str());
    assert_eq!(event["label"], "none");
    assert!(
        event["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"] == "Host")
    );
    assert_eq!(event["body"]["state"], "none");
    let r = api
        .get(&format!("/v1/events/{}", newest.to_lowercase()))
        .await;
    assert_eq!((r.status, problem_type(&r).as_str()), (400, "bad-request"));
    let r = api.get("/v1/events/7ZZZZZZZZZZZZZZZZZZZZZZZZZ").await;
    assert_eq!((r.status, problem_type(&r).as_str()), (404, "not-found"));
    let r = api
        .req("DELETE", &format!("/v1/events/{newest}"), &[], None)
        .await;
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow"), Some("GET"));

    // --- Summary -----------------------------------------------------------
    let summary = |q: &str| {
        let api = api.clone();
        let q = q.to_owned();
        async move {
            let r = api.get(&format!("/v1/events/summary?{q}")).await;
            assert_eq!(r.status, 200, "{q}: {}", r.text());
            r.json()
        }
    };
    let s = summary("group_by=reason").await;
    assert_eq!(s["group_by"], "reason");
    assert_eq!(s["total"], 4);
    assert_eq!(
        s["groups"],
        json!([{"key": "noop.pass", "count": 4, "clients": 1}])
    );
    assert_eq!(s["other_count"], 0);
    assert!(s["since"].as_str().unwrap().ends_with('Z'));
    let s = summary("group_by=path").await;
    assert_eq!(
        s["groups"],
        json!([{"key": "/index.html", "count": 3, "clients": 1},
               {"key_base64": "L2NhZuk=", "count": 1, "clients": 1}])
    );
    let s = summary("group_by=path&limit=1").await;
    assert_eq!(
        (s["total"].clone(), s["other_count"].clone()),
        (json!(4), json!(1))
    );
    let s = summary("group_by=client").await;
    assert_eq!(
        s["groups"],
        json!([{"key": "198.51.100.7", "count": 4, "clients": 1}])
    );
    let s = summary("group_by=site&site=default").await;
    assert_eq!(
        s["groups"],
        json!([{"key": "default", "count": 3, "clients": 1}])
    );
    let s = summary("group_by=field").await;
    assert_eq!(s["group_by"], "field");
    assert_eq!(
        s["groups"],
        json!([{"field": {"kind": "query", "name": "q"}, "count": 3, "clients": 1},
               {"field": {"kind": "query", "name": "x"}, "count": 1, "clients": 1}])
    );
    let s = summary("group_by=path,field&config=e").await;
    assert_eq!(
        s["groups"],
        json!([{"path": "/index.html", "field": {"kind": "query", "name": "q"},
                "count": 3, "clients": 1},
               {"path_base64": "L2NhZuk=", "field": {"kind": "query", "name": "x"},
                "count": 1, "clients": 1}])
    );
    let s = summary("group_by=path%2Cfield&flag=would_block").await;
    assert_eq!(
        (s["total"].clone(), s["groups"].clone()),
        (json!(0), json!([]))
    );
    let s = summary("group_by=site&since=2000-01-01T00:00:00Z&until=2000-01-02T00:00:00Z").await;
    assert_eq!(s["since"], "2000-01-01T00:00:00.000Z");
    assert_eq!(s["until"], "2000-01-02T00:00:00.000Z");
    assert_eq!(s["total"], 0);
    for q in [
        "",
        "group_by=label",
        "group_by=field,path",
        "group_by=reason,field",
        "group_by=site&flag=blocked",
        "group_by=site&limit=0",
        "group_by=site&cursor=x",
    ] {
        let r = api.get(&format!("/v1/events/summary?{q}")).await;
        assert_eq!(
            (r.status, problem_type(&r).as_str()),
            (400, "bad-request"),
            "{q}"
        );
    }

    // --- Label -------------------------------------------------------------
    let label = |id: &str, body: Value, q: &str, extra: Vec<(&'static str, String)>| {
        let api = api.clone();
        let path = format!("/v1/events/{id}/label{q}");
        async move {
            let extra: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
            api.send_with("POST", &path, &extra, &body).await
        }
    };
    let legit = json!({"label": "legit", "create_exception": true});
    let revision = api.get("/v1/status").await.json()["revision"]
        .as_u64()
        .unwrap();
    // The hash is the start of SHA-256("q"), as in the C3 example.
    let name = |id: &str| format!("event-{}-query-8e35c2cd", id.to_lowercase());
    let want = |id: &str| {
        json!({"kind": "Exception", "name": name(id), "origin": "api", "site": "default",
               "configs": ["e"],
               "match": {"path": {"kind": "exact", "value": "/index.html"}, "method": "GET",
                         "field": {"kind": "query", "name": "q"}},
               "action": "exclude_field", "reason": format!("labelled legit from event {id}"),
               "source_event": id})
    };

    // A dry run shows the exception and changes nothing.
    let r = label(&newest, legit.clone(), "?dry_run=true", vec![]).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let out = r.json();
    assert_eq!(out["dry_run"], true);
    assert_eq!(out["revision"], revision);
    assert_eq!(out["exception_outcome"], "created");
    assert_eq!(out["exceptions"], json!([want(&newest)]));
    assert_eq!(
        out["changes"],
        json!([{"kind": "Exception", "name": name(&newest), "operation": "created"}])
    );
    assert_eq!(out["kept_exceptions"], json!([]));
    assert_eq!(
        api.get(&format!("/v1/exceptions/{}", name(&newest)))
            .await
            .status,
        404
    );
    assert_eq!(
        api.get(&format!("/v1/events/{newest}")).await.json()["label"],
        "none"
    );

    // If-Match takes the event's ETag.
    let r = label(
        &newest,
        legit.clone(),
        "",
        vec![("If-Match", "\"l99\"".into())],
    )
    .await;
    assert_eq!(
        (r.status, problem_type(&r).as_str()),
        (412, "precondition-failed")
    );
    let r = label(&newest, legit.clone(), "", vec![("If-Match", etag.clone())]).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let out = r.json();
    assert_eq!(out["revision"], revision + 1);
    assert_eq!(out["exceptions"], json!([want(&newest)]));
    let r = api.get(&format!("/v1/exceptions/{}", name(&newest))).await;
    assert_eq!(r.json(), want(&newest));
    let r = api.get(&format!("/v1/events/{newest}")).await;
    assert_eq!(r.json()["label"], "legit");
    assert_ne!(r.header("etag"), Some(etag.as_str()));
    let r = label(&newest, legit.clone(), "", vec![("If-Match", etag.clone())]).await;
    assert_eq!(r.status, 412, "the label changed the ETag");

    // The excepted request writes no event any more (spec 14.3 step 4).
    assert_eq!(c.get(6, "default").await.action(), Action::Allow);
    assert!(env.events.flush(Duration::from_secs(10)));
    assert_eq!(count("").await, 4);

    // Labelling again replaces the unmodified exception: no change.
    let r = label(&newest, legit.clone(), "", vec![]).await;
    let out = r.json();
    assert_eq!(out["revision"], revision + 1, "{out}");
    assert_eq!(out["changes"], json!([]));
    assert_eq!(out["exceptions"], json!([want(&newest)]));

    // The operator edits it: later labels keep it.
    let mut edited = want(&newest);
    edited["reason"] = json!("checked by hand");
    let r = api
        .send("PUT", &format!("/v1/exceptions/{}", name(&newest)), &edited)
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = label(&newest, json!({"label": "attack"}), "", vec![]).await;
    let out = r.json();
    assert_eq!(out["exception_outcome"], "not_requested");
    assert_eq!(out["changes"], json!([]));
    assert_eq!(out["kept_exceptions"], json!([name(&newest)]));
    let r = label(&newest, legit.clone(), "", vec![]).await;
    let out = r.json();
    assert_eq!(out["kept_exceptions"], json!([name(&newest)]));
    assert_eq!(
        out["exceptions"],
        json!([]),
        "not created over the edited one"
    );
    assert_eq!(
        api.get(&format!("/v1/exceptions/{}", name(&newest)))
            .await
            .json()["reason"],
        "checked by hand"
    );

    // Another event's exception is removed by a later label other than
    // legit with create_exception.
    let r = label(&first, legit.clone(), "", vec![]).await;
    assert_eq!(
        r.json()["changes"][0]["operation"],
        "created",
        "{}",
        r.text()
    );
    let r = label(&first, json!({"label": "legit"}), "", vec![]).await;
    let out = r.json();
    assert_eq!(out["exception_outcome"], "not_requested");
    assert_eq!(
        out["changes"],
        json!([{"kind": "Exception", "name": name(&first), "operation": "deleted"}])
    );
    assert_eq!(
        api.get(&format!("/v1/exceptions/{}", name(&first)))
            .await
            .status,
        404
    );
    assert_eq!(
        api.get(&format!("/v1/events/{first}")).await.json()["label"],
        "legit"
    );
    // An exception the operator created under a derived name is never
    // taken over by a label.
    let middle = ids[1].clone();
    let mut own = want(&middle);
    own["reason"] = json!("written by hand");
    let r = api
        .send("PUT", &format!("/v1/exceptions/{}", name(&middle)), &own)
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let out = label(&middle, legit.clone(), "", vec![]).await.json();
    assert_eq!(out["kept_exceptions"], json!([name(&middle)]), "{out}");
    assert_eq!(
        (out["exceptions"].clone(), out["changes"].clone()),
        (json!([]), json!([]))
    );
    let out = label(&middle, json!({"label": "none"}), "", vec![])
        .await
        .json();
    assert_eq!(out["changes"], json!([]), "not removed either: {out}");
    assert_eq!(
        api.get(&format!("/v1/exceptions/{}", name(&middle)))
            .await
            .json()["reason"],
        "written by hand"
    );

    // `newest` was labelled attack, then legit again.
    assert_eq!(count("label=legit").await, 2);
    assert_eq!(count("label=attack").await, 0);

    // Request errors.
    for (body, path) in [
        (json!({"label": "ct_bogus"}), "/label"),
        (
            json!({"label": "attack", "create_exception": true}),
            "/create_exception",
        ),
        (json!({"label": "legit", "colour": "red"}), "/colour"),
    ] {
        let r = label(&first, body.clone(), "", vec![]).await;
        assert_eq!(
            (r.status, problem_type(&r).as_str()),
            (422, "validation-failed"),
            "{body}"
        );
        assert_eq!(r.json()["errors"][0]["path"], path, "{body}");
    }
    let r = label("7ZZZZZZZZZZZZZZZZZZZZZZZZZ", legit.clone(), "", vec![]).await;
    assert_eq!((r.status, problem_type(&r).as_str()), (404, "not-found"));
    let r = api
        .req(
            "POST",
            &format!("/v1/events/{first}/label"),
            &[],
            Some(("text/plain", b"legit".to_vec())),
        )
        .await;
    assert_eq!(r.status, 415);
    let r = api
        .req(
            "POST",
            &format!("/v1/events/{first}/label"),
            &[],
            Some(("application/json", b"{".to_vec())),
        )
        .await;
    assert_eq!(r.status, 400);

    // --- Metrics (C8) ------------------------------------------------------
    let text = api.get("/metrics").await.text();
    for want in [
        "shrike_events_written_total 4\n",
        "shrike_events_dropped_total{reason=\"queue_full\"} 0\n",
        "shrike_events_dropped_total{reason=\"store_error\"} 0\n",
        "shrike_events_redaction_disabled 0\n",
    ] {
        assert!(text.contains(want), "{want:?} missing from\n{text}");
    }

    // --- Every event operation was exercised --------------------------------
    let missing: Vec<_> = api
        .contract
        .operations()
        .difference(&api.contract.seen())
        .filter(|(p, _)| p.starts_with("/v1/events"))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "operations never exercised: {missing:?}"
    );
    env.stop().await;
}

/// Without an event store the event operations fail with `500`, saying so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_endpoints_without_a_store() {
    let env = Env::start(|c| {
        // A file where the events directory should be: the store is off.
        std::fs::create_dir_all(&c.state_dir).unwrap();
        std::fs::write(c.state_dir.join("events"), b"not a directory").unwrap();
    })
    .await;
    let api = env.api.clone();
    for path in [
        "/v1/events",
        "/v1/events/summary?group_by=site",
        "/v1/events/01JDZ3K7Q4R8S6T2V9W5X1Y0AB",
    ] {
        let r = api.get(path).await;
        assert_eq!(
            (r.status, problem_type(&r).as_str()),
            (500, "internal-error"),
            "{path}"
        );
        assert!(
            r.json()["detail"]
                .as_str()
                .unwrap()
                .contains("event store is off")
        );
    }
    env.stop().await;
}

/// The verdict's event id.
fn event_of(v: In) -> String {
    match v {
        In::Verdict { id, .. } => shrike_core::TransactionId::from_bytes(id).to_string(),
        other => panic!("{other:?}"),
    }
}

/// The kinds of the fields an event's findings name, over all decisions,
/// sorted and without repeats.
fn finding_kinds(e: &Value) -> Vec<String> {
    let mut kinds: Vec<String> = e["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|d| {
            d["decision"]["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .map(|f| f["field"]["kind"].as_str().unwrap().to_owned())
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

/// Puts a noop engine config with the marker, inspecting headers and body.
async fn marker_config(api: &Api, name: &str) {
    let r = api
        .send(
            "PUT",
            &format!("/v1/engine-configs/{name}"),
            &json!({"kind": "EngineConfig", "name": name, "engine": "noop",
                    "spec": {"verdict": "pass", "score": 0.6, "marker": "SECRET-MARKER",
                             "phases": ["request_headers", "request_body"]}}),
        )
        .await;
    assert!(r.status == 200 || r.status == 201, "{}", r.text());
}

async fn set_policy(api: &Api, configs: &[&str]) {
    let engines: Vec<Value> = configs
        .iter()
        .map(|c| json!({"config": c, "mode": "detect"}))
        .collect();
    let r = api
        .send(
            "PUT",
            "/v1/policies/default",
            &json!({"kind": "Policy", "name": "default", "engines": engines}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
}

/// The would-block preflight of `shrikectl set-mode block` (issue #176): with
/// two configs in detect mode, `flag=would_block&config=` counts only the
/// named config's own blocks, by path and field, with client counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn would_block_by_config_path_and_field() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    let r = api
        .send(
            "PUT",
            "/v1/engine-configs/blocker",
            &json!({"kind": "EngineConfig", "name": "blocker", "engine": "noop",
                    "spec": {"verdict": "block", "marker": "SECRET-MARKER"}}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    marker_config(&api, "e").await;
    set_policy(&api, &["blocker", "e"]).await;
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    for stream in 1..=2 {
        event_of(c.get(stream, "default").await);
    }
    // `blocker` blocks every request (in detect mode): one without the
    // marker has no finding.
    event_of(c.get_target(3, "default", b"/clean").await);
    assert!(env.events.flush(Duration::from_secs(10)));

    let count = |q: &str| {
        let api = api.clone();
        let q = q.to_owned();
        async move {
            let r = api.get(&format!("/v1/events?{q}")).await;
            assert_eq!(r.status, 200, "{q}: {}", r.text());
            r.json()["items"].as_array().unwrap().len()
        }
    };
    for (q, n) in [
        ("flag=would_block", 3),
        ("flag=would_block&config=blocker", 3),
        ("flag=would_block&config=e", 0),
        ("config=e", 3),
        ("flag=sampled", 0),
    ] {
        assert_eq!(count(q).await, n, "{q}");
    }
    let r = api
        .get("/v1/events/summary?group_by=path,field&flag=would_block&config=blocker")
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let s = r.json();
    assert_eq!(s["group_by"], "path,field");
    assert_eq!(s["total"], 3);
    assert_eq!(
        s["groups"],
        json!([{"path": "/index.html", "field": {"kind": "query", "name": "q"},
                "count": 2, "clients": 1},
               {"path": "/clean", "field": null, "count": 1, "clients": 1}])
    );
    let r = api
        .get("/v1/events/summary?group_by=reason&flag=would_block&config=e")
        .await;
    assert_eq!(r.json()["total"], 0);
    env.stop().await;
}

/// The client loop of a UI or CLI: a relative `since`, paging until the
/// cursor is `null`, with time passing between pages (review of #78, B1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_pages_keep_a_relative_window() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    marker_config(&api, "e").await;
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let mut sent = Vec::new();
    for stream in 1..=5 {
        sent.push(event_of(c.get(stream, "default").await));
    }
    assert!(env.events.flush(Duration::from_secs(10)));

    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        // The parameters in another order on later pages: the same filters.
        let path = match &cursor {
            None => "/v1/events?since=1h&limit=2".to_string(),
            Some(c) => format!("/v1/events?limit=2&cursor={c}&since=1h"),
        };
        let r = api.get(&path).await;
        assert_eq!(r.status, 200, "page {pages}: {}", r.text());
        let page = r.json();
        for e in page["items"].as_array().unwrap() {
            seen.push(e["id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pages, 3);
    sent.sort();
    sent.reverse();
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.reverse();
    assert_eq!(sorted, sent, "every event once");

    // The cursor stays bound to the filters as sent.
    let first = api.get("/v1/events?since=1h&limit=2").await.json();
    let c = first["next_cursor"].as_str().unwrap();
    for other in [
        format!("/v1/events?since=2h&limit=2&cursor={c}"),
        format!("/v1/events?limit=2&cursor={c}"),
        format!("/v1/events?since=1h&site=default&limit=2&cursor={c}"),
    ] {
        let r = api.get(&other).await;
        assert_eq!(r.status, 400, "{other}: {}", r.text());
    }
    env.stop().await;
}

/// A label never derives an exception for `body_raw`, so a later request
/// cannot move its payload there to skip inspection: another media type, a
/// broken JSON body, or more than 512 fields (review of #78, B2). A config
/// deleted since the event gives a clear `422` (N3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn labels_never_exclude_the_raw_body() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    marker_config(&api, "e").await;
    // This test is about findings, not the deadline: with the default 20 ms
    // a debug build on a loaded CI runner can fail open before the engine
    // runs, leaving no finding to check (#152). The largest deadline keeps
    // every request inspected; a request that still fails open fails the
    // test below with its stored event.
    let r = api
        .send(
            "PUT",
            "/v1/sites/default",
            &json!({"kind": "Site", "name": "default", "policy": "default", "deadline_ms": 1000}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));

    // A legit plain-text post with the marker in the query and the body.
    let plain: &[(&[u8], &[u8])] = &[(b"Content-Type", b"text/plain")];
    let legit = event_of(
        c.request(
            1,
            "default",
            b"POST",
            b"/submit?q=SECRET-MARKER",
            plain,
            Some(b"note SECRET-MARKER"),
        )
        .await,
    );
    assert!(env.events.flush(Duration::from_secs(10)));
    let stored = api.get(&format!("/v1/events/{legit}")).await.json();
    assert_eq!(finding_kinds(&stored), ["body_raw", "query"], "{stored}");

    let r = api
        .send(
            "POST",
            &format!("/v1/events/{legit}/label"),
            &json!({"label": "legit", "create_exception": true}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let out = r.json();
    assert_eq!(out["exception_outcome"], "created");
    let exceptions = out["exceptions"].as_array().unwrap();
    assert_eq!(exceptions.len(), 1, "{out}");
    assert_eq!(
        exceptions[0]["match"],
        json!({"path": {"kind": "exact", "value": "/submit"}, "method": "POST",
               "field": {"kind": "query", "name": "q"}})
    );

    // The marker moved into `body_raw` is still found: each request writes
    // an event with a `body_raw` finding.
    let mut padded = b"/submit?".to_vec();
    for i in 0..600 {
        padded.extend(format!("a{i}=1&").as_bytes());
    }
    padded.extend(b"q=SECRET-MARKER");
    let json: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/json")];
    type Attempt<'a> = (&'a [u8], &'a [(&'a [u8], &'a [u8])], Option<&'a [u8]>);
    let attempts: [Attempt<'_>; 3] = [
        (b"/submit", plain, Some(b"SECRET-MARKER")),
        (b"/submit", json, Some(br#"{"a": "x", SECRET-MARKER"#)),
        (&padded, &[], Some(b"")),
    ];
    let mut ids = Vec::new();
    for (i, (target, headers, body)) in attempts.iter().enumerate() {
        let v = c
            .request(10 + i as u64, "default", b"POST", target, headers, *body)
            .await;
        ids.push(event_of(v));
    }
    assert!(env.events.flush(Duration::from_secs(10)));
    for id in &ids {
        let r = api.get(&format!("/v1/events/{id}")).await;
        assert_eq!(r.status, 200, "{id} was not inspected: {}", r.text());
        let e = r.json();
        assert!(finding_kinds(&e).contains(&"body_raw".to_string()), "{e}");
    }

    // A config deleted since the event: a clear 422, nothing changed.
    marker_config(&api, "e2").await;
    set_policy(&api, &["e", "e2"]).await;
    let two = event_of(c.get_target(20, "default", b"/other?q=SECRET-MARKER").await);
    assert!(env.events.flush(Duration::from_secs(10)));
    set_policy(&api, &["e"]).await;
    let r = api
        .send("DELETE", "/v1/engine-configs/e2", &json!({}))
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let before = api.get(&format!("/v1/events/{two}")).await;
    let r = api
        .send(
            "POST",
            &format!("/v1/events/{two}/label"),
            &json!({"label": "legit", "create_exception": true}),
        )
        .await;
    assert_eq!(r.status, 422, "{}", r.text());
    assert!(r.text().contains("no longer exists"), "{}", r.text());
    let after = api.get(&format!("/v1/events/{two}")).await;
    assert_eq!(after.json()["label"], "none");
    assert_eq!(after.header("etag"), before.header("etag"));
    let r = api
        .send(
            "POST",
            &format!("/v1/events/{two}/label"),
            &json!({"label": "legit"}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    env.stop().await;
}

/// A form body with a raw space is withheld and its flagged field stored
/// as `__redacted_<n>__`: labelling it with `create_exception` is a `422`
/// that changes nothing and gives the exception to write by hand; the
/// hand-written one with the real name then works (issue #166).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn labels_on_a_withheld_form_field_say_what_to_write() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    marker_config(&api, "e").await;
    // Findings, not the deadline (see `labels_never_exclude_the_raw_body`).
    let r = api
        .send(
            "PUT",
            "/v1/sites/default",
            &json!({"kind": "Site", "name": "default", "policy": "default", "deadline_ms": 1000}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let form: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    let body: &[u8] = b"a SECRET-MARKER";
    let id = event_of(
        c.request(1, "default", b"POST", b"/login", form, Some(body))
            .await,
    );
    assert!(env.events.flush(Duration::from_secs(10)));
    let before = api.get(&format!("/v1/events/{id}")).await;
    let stored = before.json();
    assert!(
        stored["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("body_withheld")),
        "{stored}"
    );
    let findings: Vec<Value> = stored["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|d| {
            d["decision"]["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(findings.len(), 1, "{stored}");
    let field = &findings[0]["field"];
    let kind = field["kind"].as_str().unwrap().to_owned();
    assert_eq!(field["name"], "__redacted_15__", "{stored}");

    let r = api
        .send(
            "POST",
            &format!("/v1/events/{id}/label"),
            &json!({"label": "legit", "create_exception": true}),
        )
        .await;
    assert_eq!(r.status, 422, "{}", r.text());
    let p = r.json();
    let errors = p["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "{p}");
    assert!(
        errors.iter().all(|e| e["path"] == "/create_exception"),
        "{p}"
    );
    let lower = id.to_ascii_lowercase();
    let hint = errors[0]["message"].as_str().unwrap();
    for part in [
        format!("shrikectl events label {id} legit --create-exception=false"),
        "replace <the field's name> with the field's real name".to_owned(),
        "shrikectl apply -f FILE".to_owned(),
    ] {
        assert!(hint.contains(&part), "{part}: {hint}");
    }
    let msg = errors[1]["message"].as_str().unwrap();
    for part in [
        format!("(or PUT /v1/exceptions/event-{lower}):"),
        r#""path":{"kind":"exact","value":"/login"}"#.to_owned(),
        r#""method":"POST""#.to_owned(),
        format!(r#""field":{{"kind":"{kind}","name":"<the field's name>"}}"#),
    ] {
        assert!(msg.contains(&part), "{part}: {msg}");
    }
    // Neither the withheld value nor its placeholder is echoed back.
    let text = r.text();
    for leak in ["SECRET-MARKER", "__redacted_15__"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
    let after = api.get(&format!("/v1/events/{id}")).await;
    assert_eq!(after.json()["label"], "none");
    assert_eq!(after.header("etag"), before.header("etag"));
    assert_eq!(api.get("/v1/exceptions").await.json()["items"], json!([]));

    // What the message says: label without create_exception, then apply
    // (here: PUT) the exception with the real name. The same request is then not flagged.
    let r = api
        .send(
            "POST",
            &format!("/v1/events/{id}/label"),
            &json!({"label": "legit"}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let name = format!("event-{lower}");
    let r = api
        .send(
            "PUT",
            &format!("/v1/exceptions/{name}"),
            &json!({"kind": "Exception", "name": name, "site": "default", "configs": ["e"],
                    "match": {"path": {"kind": "exact", "value": "/login"}, "method": "POST",
                              "field": {"kind": kind, "name": "a SECRET-MARKER"}},
                    "action": "exclude_field", "source_event": id}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let again = event_of(
        c.request(2, "default", b"POST", b"/login", form, Some(body))
            .await,
    );
    assert!(env.events.flush(Duration::from_secs(10)));
    // Not flagged: either not stored at all, or stored without findings.
    let r = api.get(&format!("/v1/events/{again}")).await;
    assert!(
        r.status == 404 || (r.status == 200 && finding_kinds(&r.json()).is_empty()),
        "{} {}",
        r.status,
        r.text()
    );
    env.stop().await;
}

/// The label is stored before the exceptions are committed; if the commit
/// then fails, the old label and bookkeeping are put back (review of #78,
/// N1), with the same `ETag` (second review). The commit is made to fail
/// by a read-only revisions directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_exception_change_puts_the_old_label_back() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    marker_config(&api, "e").await;
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let id = event_of(c.get(1, "default").await);
    assert!(env.events.flush(Duration::from_secs(10)));
    let before = api.get(&format!("/v1/events/{id}")).await;
    let etag = before.header("etag").unwrap().to_owned();

    let revisions = env.config.state_dir.join("revisions");
    let mode =
        |m: u32| std::fs::set_permissions(&revisions, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    if std::fs::write(revisions.join("probe"), b"").is_ok() {
        // Running as root: permissions do not stop the write.
        let _ = std::fs::remove_file(revisions.join("probe"));
        mode(0o700);
        env.stop().await;
        return;
    }
    let r = api
        .send_with(
            "POST",
            &format!("/v1/events/{id}/label"),
            &[("If-Match", &etag)],
            &json!({"label": "legit", "create_exception": true}),
        )
        .await;
    mode(0o700);
    assert_eq!(r.status, 500, "{}", r.text());
    let after = api.get(&format!("/v1/events/{id}")).await;
    assert_eq!(after.json()["label"], "none", "the old label is back");
    let name = format!("event-{}-query-8e35c2cd", id.to_ascii_lowercase());
    assert_eq!(api.get(&format!("/v1/exceptions/{name}")).await.status, 404);

    // The failed call is invisible: the ETag is the one from before, so
    // the same request with the same If-Match goes through once the
    // directory is writable again.
    assert_eq!(after.header("etag"), Some(etag.as_str()));
    let r = api
        .send_with(
            "POST",
            &format!("/v1/events/{id}/label"),
            &[("If-Match", &etag)],
            &json!({"label": "legit", "create_exception": true}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(api.get(&format!("/v1/exceptions/{name}")).await.status, 200);
    env.stop().await;
}

/// An event stored under `events.redaction: none` carries the flag
/// `unredacted` in the API (issue #80).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unredacted_events_are_flagged() {
    let env = Env::start(|c| c.events.redaction = "none".into()).await;
    let api = env.api.clone();
    let r = api
        .send(
            "PUT",
            "/v1/engine-configs/e",
            &json!({"kind": "EngineConfig", "name": "e", "engine": "noop",
                    "spec": {"verdict": "pass", "score": 0.6, "marker": "SECRET-MARKER"}}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let id = match c.get(1, "default").await {
        In::Verdict { id, .. } => shrike_core::TransactionId::from_bytes(id).to_string(),
        other => panic!("{other:?}"),
    };
    assert!(env.events.flush(Duration::from_secs(10)));
    let e = api.get(&format!("/v1/events/{id}")).await.json();
    assert_eq!(e["flags"], json!(["unredacted"]), "{e}");
    let items = api.get("/v1/events").await.json();
    assert_eq!(items["items"][0]["flags"], json!(["unredacted"]));
    env.stop().await;
}

/// The ML engine through the daemon (W12): a bundle uploaded to the
/// artifact store, an `ml` engine config that references it by digest, a
/// policy in block mode, and traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ml_engine_from_an_uploaded_bundle() {
    let env = Env::start(|_| {}).await;
    let api = env.api.clone();
    let bundle = tiny_bundle();
    let r = api
        .req(
            "POST",
            "/v1/artifacts",
            &[],
            Some(("application/octet-stream", bundle)),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let model = r.json()["ref"].as_str().unwrap().to_owned();

    assert_eq!(model, format!("sha256:{TINY}"));

    // builtin:general is served only when the digest list names it with
    // its digest (C6 check 1, C9).
    let list = env.dir.join("builtin-artifacts.sha256");
    let put_builtin = async || {
        api.send(
            "PUT",
            "/v1/engine-configs/b",
            &json!({"kind": "EngineConfig", "name": "b", "engine": "ml",
                    "spec": {"model": "builtin:general", "runtime": {"workers": 1}}}),
        )
        .await
    };
    for (contents, want) in [
        (
            format!("{}  general\n", "0".repeat(64)),
            "does not match the built-in digest list",
        ),
        (format!("{TINY}  other\n"), "it is not listed in"),
        ("not a digest list\n".to_owned(), "line 1 of"),
    ] {
        std::fs::write(&list, contents).unwrap();
        let r = put_builtin().await;
        assert_eq!(r.status, 422, "{}", r.text());
        assert_eq!(r.json()["errors"][0]["path"], "/spec/model");
        let message = r.json()["errors"][0]["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            message.starts_with("bundle.artifact: artifact builtin:general ")
                && message.contains(want),
            "{message}"
        );
        // The admin API does not list or find the file, and says why.
        let r = api.get("/v1/artifacts/builtin:general").await;
        assert_eq!(r.status, 404, "{}", r.text());
        let detail = r.json()["detail"].as_str().unwrap().to_owned();
        assert!(
            detail.starts_with("artifact builtin:general does not exist: it ")
                && detail.contains(want)
                && detail.ends_with("; reinstall the shrike package"),
            "{detail}"
        );
        let r = api
            .req("DELETE", "/v1/artifacts/builtin:general", &[], None)
            .await;
        assert_eq!(r.status, 404, "{}", r.text());
        assert_eq!(r.json()["detail"], detail.as_str());
        let r = api.get("/v1/artifacts").await;
        assert!(!r.text().contains("builtin:general"), "{}", r.text());
    }
    std::fs::remove_file(&list).unwrap();
    let r = put_builtin().await;
    assert_eq!(r.status, 422, "{}", r.text());
    assert!(r.text().contains("is missing"), "{}", r.text());
    std::fs::write(&list, format!("{TINY}  general\n")).unwrap();
    let r = put_builtin().await;
    assert_eq!(r.status, 201, "{}", r.text());
    let r = api.get("/v1/artifacts/builtin:general").await;
    assert_eq!(r.json()["digest"], model);
    let r = api.req("DELETE", "/v1/engine-configs/b", &[], None).await;
    assert_eq!(r.status, 200, "{}", r.text());

    // An artifact that is not a bundle fails the C6 load checks.
    let r = api
        .req(
            "POST",
            "/v1/artifacts",
            &[],
            Some(("application/octet-stream", b"not a bundle".to_vec())),
        )
        .await;
    let junk = r.json()["ref"].as_str().unwrap().to_owned();
    let r = api
        .send(
            "PUT",
            "/v1/engine-configs/m",
            &json!({"kind": "EngineConfig", "name": "m", "engine": "ml", "spec": {"model": junk}}),
        )
        .await;
    assert_eq!(r.status, 422, "{}", r.text());
    assert!(
        r.json()["errors"][0]["message"]
            .as_str()
            .unwrap()
            .starts_with("bundle.tar: "),
        "{}",
        r.text()
    );

    let r = api
        .send(
            "PUT",
            "/v1/engine-configs/m",
            &json!({"kind": "EngineConfig", "name": "m", "engine": "ml",
                    "spec": {"model": model, "runtime": {"workers": 1}}}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let r = api
        .send(
            "PUT",
            "/v1/policies/default",
            &json!({"kind": "Policy", "name": "default",
                    "engines": [{"config": "m", "mode": "block"}]}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = api.get("/v1/status").await;
    assert_eq!(
        r.json()["engines"],
        json!([{"config": "m", "engine": "ml", "state": "ready",
                "phases": ["request_headers", "request_body", "log"]}])
    );

    let mut c = Connector::connect(&env.config.connector.socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { .. }));
    let plain = c.get_target(1, "default", b"/search?q=red+shoes").await;
    assert!(
        matches!(
            plain,
            In::Verdict {
                action: Action::Allow,
                ..
            }
        ),
        "{plain:?}"
    );
    let attack = c
        .get_target(3, "default", b"/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
        .await;
    assert!(
        matches!(
            attack,
            In::Verdict {
                action: Action::Block,
                ..
            }
        ),
        "{attack:?}"
    );

    let text = api.get("/metrics").await.text();
    for want in [
        format!(
            "shrike_ml_model_info{{config=\"m\",name=\"fixture\",version=\"0.1.0\",digest=\"{model}\",gates_passed=\"false\",prefilter_version=\"1\"}} 1\n"
        ),
        "shrike_ml_fields_total{config=\"m\",outcome=\"scored\"} ".to_owned(),
        "shrike_ml_windows_per_request_count{config=\"m\"} 2\n".to_owned(),
        "shrike_ml_inference_duration_seconds_count{config=\"m\"} 2\n".to_owned(),
    ] {
        assert!(text.contains(&want), "{want} missing from\n{text}");
    }
    env.stop().await;
}
