//! Contract tests of the admin API (W6): every operation of C3 except the
//! event operations (W7), against a daemon with the `noop` engine. Each
//! response is checked against `openapi.yaml` (status, media type,
//! required headers, body schema) by `contract.rs`, and the main test
//! fails if an operation was never exercised.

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

struct Env {
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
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
        std::fs::write(builtin.join("general"), b"packaged model").unwrap();
        let options = Options {
            registry: Registry::builtin(),
            defaults: DEFAULTS
                .iter()
                .map(|t| Resource::from_yaml(t, 1).unwrap())
                .collect(),
            sink: Arc::new(shriked::NoEvents),
            limits: common::test_limits(),
        };
        let daemon = Daemon::start(&config, options).await.unwrap();
        let server = api::start_with(&config, &daemon, None, builtin)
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
    assert_eq!(r.json()["items"][0]["kind"], "noop");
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
    assert!(
        r.json()["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("colour"),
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
    assert_eq!(r.json()["errors"][0]["path"], "/resources/0");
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
    };
    let daemon = Daemon::start(&config, options).await.unwrap();
    let e = api::start(&config, &daemon, None).await.unwrap_err();
    assert!(e.contains("api.tls"), "{e}");
    daemon.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
