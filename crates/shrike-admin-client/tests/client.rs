//! The generated methods build the requests the contract describes and
//! decode the answers; the HTTP transport sends the token.

use shrike_admin_client::{
    Client, Error, ListEventsParams, PutSiteParams, RawResponse, Request, Transport, types,
};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};

/// Records the request and answers with a fixed response.
struct Fake {
    seen: RefCell<Vec<Request>>,
    status: u16,
    body: &'static str,
}

impl Transport for Fake {
    fn send(&self, request: Request) -> Result<RawResponse, String> {
        self.seen.borrow_mut().push(request);
        Ok(RawResponse {
            status: self.status,
            etag: Some("\"abc\"".into()),
            body: self.body.as_bytes().to_vec(),
        })
    }
}

fn fake(status: u16, body: &'static str) -> Client<Fake> {
    Client::with_transport(Fake {
        seen: RefCell::new(Vec::new()),
        status,
        body,
    })
}

const WRITE_RESULT: &str = r#"{"revision": 8, "dry_run": false,
    "changes": [{"kind": "Site", "name": "shop", "operation": "created"}]}"#;

#[test]
fn put_builds_the_request_and_decodes_the_write_result() {
    let api = fake(201, WRITE_RESULT);
    let site: types::Site =
        serde_json::from_str(r#"{"kind": "Site", "name": "shop", "policy": "default"}"#)
            .expect("a valid site");
    let params = PutSiteParams {
        if_none_match: Some("*".into()),
        dry_run: Some(true),
        ..Default::default()
    };
    let r = api.put_site("shop", &site, &params).expect("success");
    assert_eq!(r.status, 201);
    assert_eq!(r.etag.as_deref(), Some("\"abc\""));
    assert_eq!(r.body.revision.get(), 8);

    let seen = api_requests(&api);
    assert_eq!(seen.len(), 1);
    let req = &seen[0];
    assert_eq!(req.method, "PUT");
    assert_eq!(req.path, "/v1/sites/shop?dry_run=true");
    assert_eq!(req.headers, vec![("If-None-Match", "*".to_string())]);
    let (ctype, body) = req.body.as_ref().expect("a body");
    assert_eq!(*ctype, "application/json");
    let sent: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    assert_eq!(sent["name"], "shop");
}

#[test]
fn query_values_and_path_segments_are_encoded() {
    let api = fake(200, r#"{"items": [], "next_cursor": null}"#);
    let params = ListEventsParams {
        path: Some("/a b&c".into()),
        action: Some(types::Action::Block),
        limit: Some(5),
        ..Default::default()
    };
    api.list_events(&params).expect("success");
    api.get_artifact("builtin:ml/v1").ok();
    let seen = api_requests(&api);
    assert_eq!(
        seen[0].path,
        "/v1/events?action=block&path=%2Fa%20b%26c&limit=5"
    );
    assert_eq!(seen[1].path, "/v1/artifacts/builtin%3Aml%2Fv1");
}

#[test]
fn an_error_status_carries_the_problem() {
    let api = fake(
        404,
        r#"{"type": "urn:shrike:problem:not-found", "title": "The resource does not exist",
            "status": 404, "detail": "Site shop does not exist."}"#,
    );
    match api.get_site("shop") {
        Err(Error::Api {
            status: 404,
            problem: Some(p),
            ..
        }) => assert_eq!(p.detail, "Site shop does not exist."),
        other => panic!("expected a 404 problem, got {other:?}"),
    }
}

#[test]
fn an_undecodable_success_body_is_a_decode_error() {
    let api = fake(200, r#"{"revision": "eight"}"#);
    assert!(matches!(
        api.reload_resources(&Default::default()),
        Err(Error::Decode { status: 200, .. })
    ));
}

fn api_requests(api: &Client<Fake>) -> Vec<Request> {
    api.transport().seen.borrow().clone()
}

#[test]
fn the_http_transport_sends_the_token_and_reads_status_and_etag() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            head.push(line.trim_end().to_string());
        }
        let length: usize = head
            .iter()
            .find_map(|h| {
                h.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .map(|v| v.parse().expect("length"))
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).expect("body");
        let reply = "{\"revision\": 2, \"dry_run\": false, \"changes\": []}";
        write!(
            &stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"e1\"\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .expect("write");
        (head, body)
    });

    let api = shrike_admin_client::connect(&format!("http://{addr}/"), Some("s3cret"));
    let mode: types::EngineModePatch =
        serde_json::from_str(r#"{"mode": "block"}"#).expect("a valid patch");
    let r = api
        .patch_policy_engine_mode("default", "ml-default", &mode, &Default::default())
        .expect("success");
    assert_eq!(r.status, 200);
    assert_eq!(r.etag.as_deref(), Some("\"e1\""));
    assert!(
        !format!("{api:?}").contains("s3cret"),
        "Debug must not print the token"
    );

    let (head, body) = server.join().expect("server");
    assert_eq!(
        head[0],
        "PATCH /v1/policies/default/engines/ml-default HTTP/1.1"
    );
    assert!(
        head.iter()
            .any(|h| h == "authorization: Bearer s3cret" || h == "Authorization: Bearer s3cret")
    );
    assert!(
        head.iter()
            .any(|h| h.eq_ignore_ascii_case("content-type: application/json"))
    );
    assert_eq!(body, br#"{"mode":"block"}"#);
}

/// `Status.control_plane.state` and `last_error.code` are open enums (C10):
/// a value a newer daemon adds must still decode. Fails if someone closes
/// them with an `enum:` in the contract (team 4, #242).
#[test]
fn control_plane_link_state_and_code_stay_open() {
    let link: types::ControlPlaneLink = serde_json::from_str(
        r#"{"state": "future_state", "url": "https://cp.example",
            "instance_id": null, "last_contact_at": null, "delivery": null,
            "events_pending": 0,
            "last_error": {"code": "future_code", "message": "m",
                           "time": "2026-12-28T12:00:00Z"}}"#,
    )
    .unwrap();
    assert_eq!(link.state, "future_state");
    assert_eq!(link.last_error.unwrap().code, "future_code");
}

/// `origin`, `cause` and `changes[].operation` are open enums (C10): a
/// value a newer daemon adds must still decode, and a rollback result
/// carries `skipped` (team 4, #244).
#[test]
fn origin_cause_and_operation_stay_open_and_rollback_has_skipped() {
    let rev: types::RevisionSummary = serde_json::from_str(
        r#"{"revision": 4, "time": "2026-12-28T12:00:00Z", "cause": "future_cause",
            "source_revision": null,
            "changes": [{"kind": "Policy", "name": "edge",
                         "operation": "future_operation", "origin": "future_origin"}]}"#,
    )
    .unwrap();
    assert_eq!(rev.cause, "future_cause");
    assert_eq!(rev.changes[0].operation, "future_operation");
    assert_eq!(rev.changes[0].origin.as_ref().unwrap().0, "future_origin");

    let policy: types::Policy = serde_json::from_str(
        r#"{"kind": "Policy", "name": "edge", "origin": "future_origin",
            "control_plane": {"url": "https://cp.example", "config_set": "edge-set"},
            "engines": []}"#,
    )
    .unwrap();
    assert_eq!(policy.origin.unwrap().0, "future_origin");
    assert_eq!(
        policy.control_plane.unwrap().config_set.as_str(),
        "edge-set"
    );

    let r: types::RollbackResult = serde_json::from_str(
        r#"{"revision": 9, "dry_run": false,
            "changes": [{"kind": "Policy", "name": "edge", "operation": "replaced",
                         "origin": "control_plane"}],
            "skipped": [{"kind": "Site", "name": "shop"}]}"#,
    )
    .unwrap();
    assert_eq!(r.skipped.len(), 1);
    assert_eq!(r.skipped[0].name.as_str(), "shop");
    assert_eq!(r.changes[0].origin.as_ref().unwrap().0, "control_plane");
}
