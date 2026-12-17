//! End-to-end tests: real nginx, the real module, the test peer in place of
//! `shriked`, and a stub upstream (spec 11.1). Failure cases 1 to 3 of spec
//! 11.2 and the failure handling of spec 8.4 are covered here.
//!
//! Run with `scripts/check nginx` (see tests/e2e/README.md).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use shrike_e2e::http::{Response, Upstream, fnv, request};
use shrike_e2e::nginx::{Conf, Env, Nginx, free_port, test_dir, write_conf};
use shrike_e2e::peer::{Ack, Peer, PeerConfig};
use shrike_e2e::ulid_text;

/// `shrike_timeout` in the generated configuration.
const TIMEOUT: Duration = Duration::from_millis(200);

/// Allowance on top of a deadline for scheduling, proxying and, under
/// AddressSanitizer, slower code. `SHRIKE_E2E_SLACK_MS` overrides it.
fn slack() -> Duration {
    let ms = std::env::var("SHRIKE_E2E_SLACK_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    Duration::from_millis(ms)
}

struct Setup {
    dir: PathBuf,
    peer: Peer,
    up: Upstream,
    nginx: Nginx,
}

fn setup_with(name: &str, conf: &Conf, peer_cfg: PeerConfig, peer_running: bool) -> Setup {
    let env = Env::from_env();
    let dir = test_dir(name);
    let sock = dir.join("shriked.sock");
    let mut peer = Peer::start(&sock, peer_cfg).expect("test peer");
    if !peer_running {
        peer.stop();
    }
    let up = Upstream::start().expect("upstream");
    let nginx = Nginx::start(&env, &dir, &sock, up.port, conf);
    Setup {
        dir,
        peer,
        up,
        nginx,
    }
}

/// nginx with the peer running and every worker connected.
fn setup(name: &str, conf: &Conf) -> Setup {
    let s = setup_with(name, conf, PeerConfig::default(), true);
    wait_ready(&s, conf.workers.max(1));
    s
}

/// Waits until requests reach the peer (the connections are ready).
///
/// It sends `/probe` requests until one reaches the peer. How many that
/// takes is not fixed: the peer counts a HELLO before nginx has read its
/// HELLO_ACK, so a probe can still get the fail mode (and reach the
/// upstream uninspected). Tests that count upstream requests therefore
/// count from [`upstream_mark`], taken after setup, not from zero.
fn wait_ready(s: &Setup, workers: usize) {
    assert!(
        s.peer
            .wait_for(Duration::from_secs(10), |o| o.hellos >= workers),
        "workers did not connect to the peer"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut n = 0;
    loop {
        n += 1;
        let id = format!("probe-{n}");
        let r = get(s, "/probe", &[("x-test-id", &id)]);
        assert_eq!(r.status, 200);
        if s.peer.request(&id).is_some() {
            return;
        }
        assert!(Instant::now() < deadline, "requests never reached the peer");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The number of requests the upstream has seen so far, as a starting point
/// for [`upstream_targets_since`].
fn upstream_mark(s: &Setup) -> usize {
    s.up.seen().len()
}

/// The targets of the upstream requests after `mark`, sorted (the upstream
/// records them in order of completion).
fn upstream_targets_since(s: &Setup, mark: usize) -> Vec<String> {
    let mut t: Vec<String> =
        s.up.seen()
            .into_iter()
            .skip(mark)
            .map(|r| r.target)
            .collect();
    t.sort();
    t
}

fn get(s: &Setup, target: &str, headers: &[(&str, &str)]) -> Response {
    request(s.nginx.port, "GET", target, headers, None).expect("request to nginx")
}

fn post(s: &Setup, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Response {
    request(s.nginx.port, "POST", target, headers, Some(body)).expect("request to nginx")
}

fn body_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn field(line: &str, n: usize) -> &str {
    line.split(' ').nth(n).unwrap_or("")
}

#[test]
fn allow_forwards_the_request_fields() {
    let s = setup(
        "allow",
        &Conf {
            server: "shrike_site shop-eu;".into(),
            ..Conf::default()
        },
    );
    let r = get(
        &s,
        "/a/b?q=1&x=%27",
        &[("x-test-id", "allow"), ("X-Custom", "Value")],
    );
    assert_eq!(r.status, 200);
    assert!(
        r.text().starts_with("upstream /a/b?q=1&x=%27"),
        "{}",
        r.text()
    );
    let seen = s.peer.request("allow").expect("peer saw the request");
    assert_eq!(seen.site, b"shop-eu");
    assert_eq!(seen.method, b"GET");
    assert_eq!(seen.target, b"/a/b?q=1&x=%27");
    assert_eq!(seen.http_version, 11);
    assert_eq!(seen.server_port, s.nginx.port);
    assert!(seen.no_body);
    assert!(!seen.tls);
    assert_eq!(seen.content_length, None);
    assert_eq!(
        seen.client.map(|a| a.ip().to_string()).as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(seen.peer, seen.client);
    // Headers keep their case and order.
    let names: Vec<&[u8]> = seen.headers.iter().map(|(n, _)| n.as_slice()).collect();
    assert_eq!(names.first().copied(), Some(&b"Host"[..]));
    assert_eq!(seen.header("x-custom"), Some(&b"Value"[..]));
    assert!(names.contains(&&b"X-Custom"[..]));
    let line = s.nginx.access_line("/a/b?q=1&x=%27");
    assert_eq!(field(&line, 0), "200");
    assert_eq!(field(&line, 1), "allow");
    assert_eq!(
        field(&line, 2),
        ulid_text(&seen.verdict_id.expect("verdict id"))
    );
    assert_eq!(field(&line, 4), "test");

    // An ALLOW with an empty reason: $shrike_reason is not found (issue #86).
    let r = get(&s, "/noreason", &[("x-shrike-test", "allow,reason=")]);
    assert_eq!(r.status, 200);
    let line = s.nginx.access_line("/noreason");
    assert_eq!(field(&line, 1), "allow");
    assert_eq!(field(&line, 4), "-");
    s.nginx.finish();
}

/// One request over cleartext HTTP/2 with curl; returns (status, body).
fn curl_h2(port: u16, target: &str, headers: &[&str]) -> (u16, String) {
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "-sS",
        "--http2-prior-knowledge",
        "-o",
        "-",
        "-w",
        "\n%{http_code}",
    ]);
    for h in headers {
        cmd.args(["-H", h]);
    }
    let out = cmd
        .arg(format!("http://127.0.0.1:{port}{target}"))
        .output()
        .unwrap_or_else(|e| panic!("running curl (needed for the HTTP/2 test): {e}"));
    assert!(
        out.status.success(),
        "curl: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", ""));
    (code.trim().parse().unwrap_or(0), body.to_string())
}

#[test]
fn http2_requests_are_inspected_like_http1() {
    // Spec 8.5: HTTP/2 needs no special handling. The host travels as
    // :authority and reaches the daemon as a `host` header.
    let h2 = free_port();
    let s = setup(
        "http2",
        &Conf {
            server: format!("listen 127.0.0.1:{h2} http2;"),
            ..Conf::default()
        },
    );
    let (status, body) = curl_h2(h2, "/h2?a=1", &["x-test-id: h2-allow", "X-Custom: v"]);
    assert_eq!(status, 200);
    assert!(body.starts_with("upstream /h2?a=1"), "{body}");
    let seen = s.peer.request("h2-allow").expect("peer saw the request");
    assert_eq!(seen.http_version, 20);
    assert_eq!(seen.method, b"GET");
    assert_eq!(seen.target, b"/h2?a=1");
    assert_eq!(seen.server_port, h2);
    let host = format!("127.0.0.1:{h2}");
    assert_eq!(seen.header("host"), Some(host.as_bytes()));
    assert_eq!(seen.header("x-custom"), Some(&b"v"[..]));

    let (status, body) = curl_h2(
        h2,
        "/h2-attack",
        &["x-test-id: h2-block", "x-shrike-test: block,status=403"],
    );
    assert_eq!(status, 403);
    let seen = s.peer.request("h2-block").expect("peer saw the request");
    let id = ulid_text(&seen.verdict_id.expect("verdict id"));
    assert!(body.contains(&id), "{body}");
    s.nginx.finish();
}

#[test]
fn block_answers_the_verdict_status_with_the_transaction_id() {
    let s = setup("block", &Conf::default());
    let mark = upstream_mark(&s);
    let r = get(
        &s,
        "/attack",
        &[
            ("x-test-id", "b1"),
            ("x-shrike-test", "block,status=451,score=97,reason=ml.sqli"),
        ],
    );
    assert_eq!(r.status, 451);
    let seen = s.peer.request("b1").expect("peer saw the request");
    let id = ulid_text(&seen.verdict_id.expect("verdict id"));
    assert!(
        r.text().contains(&id),
        "block page shows the transaction id {id}: {}",
        r.text()
    );
    assert!(
        r.text()
            .contains("contact the operator of this site and quote the transaction id"),
        "block page tells the visitor what to do: {}",
        r.text()
    );
    assert_eq!(
        upstream_targets_since(&s, mark),
        Vec::<String>::new(),
        "a blocked request does not reach the upstream"
    );
    let line = s.nginx.access_line("/attack");
    assert_eq!(line, format!("451 block {id} 97 ml.sqli /attack"));

    // A HEAD request gets the status without a body.
    let r = request(
        s.nginx.port,
        "HEAD",
        "/head",
        &[("x-shrike-test", "block")],
        None,
    )
    .expect("head");
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty());
    s.nginx.finish();
}

#[test]
fn invalid_status_and_unknown_actions_block_with_fallbacks() {
    let s = setup("fallbacks", &Conf::default());
    let mark = upstream_mark(&s);
    // C2 rule 17: a BLOCK status outside 400-599, or 444, becomes 403.
    assert_eq!(
        get(&s, "/s200", &[("x-shrike-test", "block,status=200")]).status,
        403
    );
    assert_eq!(
        get(&s, "/s444", &[("x-shrike-test", "block,status=444")]).status,
        403
    );
    // Spec 5.3: DECEIVE (3) and unknown actions are treated as BLOCK.
    assert_eq!(
        get(&s, "/deceive", &[("x-shrike-test", "action=3,status=429")]).status,
        429
    );
    assert_eq!(
        get(&s, "/unknown", &[("x-shrike-test", "action=9")]).status,
        403
    );
    assert_eq!(
        upstream_targets_since(&s, mark),
        Vec::<String>::new(),
        "blocked requests do not reach the upstream"
    );
    s.nginx.finish();
}

#[test]
fn error_page_replaces_the_block_page_and_is_not_inspected_again() {
    let conf = Conf {
        server: "error_page 403 /blocked.html;\n        location = /blocked.html { shrike on; }"
            .into(),
        ..Conf::default()
    };
    let s = setup("errorpage", &conf);
    fs::write(s.dir.join("html/blocked.html"), "custom block page\n").expect("page");
    let before = s.peer.stream_count();
    let r = get(&s, "/x", &[("x-shrike-test", "block")]);
    assert_eq!(r.status, 403);
    assert_eq!(r.text(), "custom block page\n");
    // The internal redirect to /blocked.html was not sent to the daemon.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(s.peer.stream_count(), before + 1);
    // The variables still show the outcome after the redirect.
    let line = s.nginx.access_line("/x");
    assert_eq!(field(&line, 1), "block");
    s.nginx.finish();
}

#[test]
fn need_body_sends_the_body_and_the_upstream_gets_it_unchanged() {
    let s = setup("body", &Conf::default());
    let mark = upstream_mark(&s);
    let body = body_of(5000);
    let r = post(
        &s,
        "/upload",
        &[("x-test-id", "b"), ("x-shrike-test", "body=131072")],
        &body,
    );
    assert_eq!(r.status, 200);
    assert!(
        r.text()
            .contains(&format!("body_len=5000 body_fnv={:016x}", fnv(&body))),
        "{}",
        r.text()
    );
    let seen = s.peer.request("b").expect("seen");
    assert_eq!(seen.content_length, Some(5000));
    assert!(!seen.no_body);
    assert_eq!(seen.body, body);
    assert!(seen.body_last);
    assert!(!seen.body_truncated);

    // Over the limit: the daemon gets the first bytes, flagged truncated;
    // the upstream still gets the whole body.
    let r = post(
        &s,
        "/big",
        &[("x-test-id", "t"), ("x-shrike-test", "body=1000")],
        &body,
    );
    assert_eq!(r.status, 200);
    assert!(r.text().contains("body_len=5000"), "{}", r.text());
    let seen = s.peer.request("t").expect("seen");
    assert_eq!(seen.body, body[..1000]);
    assert!(seen.body_last && seen.body_truncated);

    // Block after the body.
    let r = post(
        &s,
        "/evil",
        &[("x-shrike-test", "body=65536,block")],
        b"id=1' OR '1'='1",
    );
    assert_eq!(r.status, 403);
    assert_eq!(
        upstream_targets_since(&s, mark),
        ["/big", "/upload"],
        "only the allowed requests reached the upstream"
    );
    s.nginx.finish();
}

#[test]
fn bodies_buffered_to_a_file_and_chunked_bodies() {
    let conf = Conf {
        http: "client_body_buffer_size 1k;\n    client_max_body_size 2m;".into(),
        ..Conf::default()
    };
    let s = setup("bodyfile", &conf);
    let body = body_of(300_000);
    let r = post(
        &s,
        "/file",
        &[("x-test-id", "f"), ("x-shrike-test", "body=200000")],
        &body,
    );
    assert_eq!(r.status, 200);
    assert!(
        r.text()
            .contains(&format!("body_len=300000 body_fnv={:016x}", fnv(&body))),
        "{}",
        r.text()
    );
    let seen = s.peer.request("f").expect("seen");
    assert_eq!(seen.body.len(), 200_000);
    assert!(
        seen.body == body[..200_000],
        "body prefix read back from the temporary file"
    );
    assert!(seen.body_truncated);
    assert_eq!(seen.body_frames, 4, "64 KiB frames");

    let small = body_of(2500);
    let r = post(
        &s,
        "/chunked",
        &[
            ("x-test-id", "c"),
            ("x-shrike-test", "body=65536"),
            ("Transfer-Encoding", "chunked"),
        ],
        &small,
    );
    assert_eq!(r.status, 200);
    assert!(r.text().contains("body_len=2500"), "{}", r.text());
    let seen = s.peer.request("c").expect("seen");
    assert_eq!(seen.content_length, None);
    assert!(!seen.no_body);
    assert_eq!(seen.body, small);
    s.nginx.finish();
}

#[test]
fn no_verdict_within_the_timeout_fails_open_and_aborts() {
    let s = setup("timeout", &Conf::default());
    let r = get(
        &s,
        "/slow",
        &[("x-test-id", "slow"), ("x-shrike-test", "delay=2000,block")],
    );
    assert_eq!(r.status, 200, "fail open");
    assert!(
        r.elapsed >= TIMEOUT - Duration::from_millis(10),
        "waited for the timeout: {:?}",
        r.elapsed
    );
    assert!(
        r.elapsed < TIMEOUT + slack(),
        "no longer than the timeout: {:?}",
        r.elapsed
    );
    assert!(
        s.peer
            .wait_request("slow", Duration::from_secs(2), |x| x.aborted)
            .is_some(),
        "the connector sent ABORT"
    );
    let line = s.nginx.access_line("/slow");
    assert_eq!(field(&line, 1), "fail_open");
    assert_eq!(field(&line, 4), "timeout");
    // A silent stream as well; the late verdict of the first one is ignored.
    let r = get(&s, "/silent", &[("x-shrike-test", "silent")]);
    assert_eq!(r.status, 200);
    thread::sleep(Duration::from_millis(2000));
    assert_eq!(get(&s, "/after", &[("x-shrike-test", "block")]).status, 403);
    s.nginx.finish();
}

#[test]
fn fail_mode_closed_answers_503() {
    let conf = Conf {
        server: "location /closed { shrike on; shrike_fail_mode closed; proxy_pass http://127.0.0.1:1; }".into(),
        ..Conf::default()
    };
    let s = setup("closed", &conf);
    let r = get(&s, "/closed/slow", &[("x-shrike-test", "silent")]);
    assert_eq!(r.status, 503);
    assert!(r.elapsed < TIMEOUT + slack());
    let r = get(&s, "/closed/err", &[("x-shrike-test", "error=3")]);
    assert_eq!(r.status, 503);
    let line = s.nginx.access_line("/closed/err");
    assert_eq!(field(&line, 1), "fail_closed");
    assert_eq!(field(&line, 4), "overloaded");
    s.nginx.finish();
}

#[test]
fn stream_errors_apply_the_fail_mode() {
    let s = setup("errors", &Conf::default());
    for (code, reason) in [
        ("3", "overloaded"),
        ("4", "error"),
        ("1", "error"),
        ("77", "error"),
    ] {
        let uri = format!("/e{code}");
        let r = get(&s, &uri, &[("x-shrike-test", &format!("error={code}"))]);
        assert_eq!(r.status, 200);
        assert!(r.elapsed < slack(), "no waiting for the timeout");
        let line = s.nginx.access_line(&uri);
        assert_eq!(field(&line, 1), "fail_open");
        assert_eq!(field(&line, 4), reason);
    }
    // The connection is still usable.
    assert_eq!(get(&s, "/ok", &[("x-shrike-test", "block")]).status, 403);
    assert_eq!(s.peer.observed(|o| o.hellos), 1);
    s.nginx.finish();
}

#[test]
fn connection_failures_fail_open_and_reconnect() {
    let s = setup("connfail", &Conf::default());
    for (i, script) in ["error0=1", "garbage", "close"].iter().enumerate() {
        let r = get(&s, &format!("/c{i}"), &[("x-shrike-test", script)]);
        assert_eq!(r.status, 200, "{script}");
        assert!(r.elapsed < slack(), "{script}: no waiting for the timeout");
        // Reconnected within the first backoff step (100 ms) and usable.
        assert!(
            s.peer
                .wait_for(Duration::from_secs(3), |o| o.hellos >= i + 2),
            "{script}: reconnected"
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while get(&s, "/probe2", &[("x-shrike-test", "block")]).status != 403 {
            assert!(Instant::now() < deadline, "{script}: blocking resumed");
            thread::sleep(Duration::from_millis(20));
        }
    }
    s.nginx.finish();
}

#[test]
fn a_partial_frame_closes_the_connection_after_5s() {
    let s = setup("partial", &Conf::default());
    let r = get(&s, "/p", &[("x-shrike-test", "partial")]);
    assert_eq!(r.status, 200);
    assert!(r.elapsed < TIMEOUT + slack());
    let t = Instant::now();
    assert!(
        s.peer.wait_for(Duration::from_secs(8), |o| o.hellos >= 2),
        "reconnected"
    );
    let waited = t.elapsed();
    assert!(
        waited > Duration::from_secs(4),
        "closed by the 5 s partial-frame timer: {waited:?}"
    );
    s.nginx.finish();
}

#[test]
fn no_hello_ack_or_a_bad_version_fails_open_without_waiting() {
    for (name, ack) in [
        ("never", Ack::Never),
        ("v2", Ack::Version(2)),
        ("v0", Ack::Version(0)),
        ("err", Ack::Error(2)),
    ] {
        let s = setup_with(
            name,
            &Conf::default(),
            PeerConfig {
                ack,
                ..PeerConfig::default()
            },
            true,
        );
        assert!(s.peer.wait_for(Duration::from_secs(5), |o| o.hellos >= 1));
        for i in 0..3 {
            let r = get(&s, &format!("/n{i}"), &[("x-shrike-test", "block")]);
            assert_eq!(r.status, 200, "{name}");
            assert!(
                r.elapsed < Duration::from_millis(100) + slack() / 3,
                "{name}: {:?}",
                r.elapsed
            );
        }
        assert_eq!(
            s.peer.stream_count(),
            0,
            "{name}: nothing sent before HELLO_ACK"
        );
        let line = s.nginx.access_line("/n0");
        assert_eq!(field(&line, 4), "unavailable");
        s.nginx.finish();
    }
}

#[test]
fn max_streams_limits_streams_in_flight() {
    let s = setup_with(
        "maxstreams",
        &Conf {
            timeout: Some("2s"),
            ..Conf::default()
        },
        PeerConfig {
            ack: Ack::Normal,
            max_streams: 1,
        },
        true,
    );
    wait_ready(&s, 1);
    let port = s.nginx.port;
    let slow = thread::spawn(move || {
        request(
            port,
            "GET",
            "/slow",
            &[("x-shrike-test", "delay=600,block")],
            None,
        )
        .expect("slow")
    });
    thread::sleep(Duration::from_millis(200));
    let r = get(&s, "/second", &[("x-shrike-test", "block")]);
    assert_eq!(r.status, 200, "over max streams: fail open");
    assert!(r.elapsed < slack());
    assert_eq!(field(&s.nginx.access_line("/second"), 4), "overloaded");
    assert_eq!(slow.join().expect("join").status, 403);
    s.nginx.finish();
}

#[test]
fn client_disconnect_sends_abort() {
    use std::io::Write;
    let s = setup(
        "abort",
        &Conf {
            timeout: Some("5s"),
            ..Conf::default()
        },
    );
    let mut c = std::net::TcpStream::connect(("127.0.0.1", s.nginx.port)).expect("connect");
    c.write_all(
        b"GET /gone HTTP/1.1\r\nHost: x\r\nx-test-id: gone\r\nx-shrike-test: silent\r\n\r\n",
    )
    .expect("write");
    assert!(
        s.peer
            .wait_request("gone", Duration::from_secs(2), |_| true)
            .is_some()
    );
    drop(c);
    assert!(
        s.peer
            .wait_request("gone", Duration::from_secs(2), |x| x.aborted)
            .is_some(),
        "ABORT after the client went away"
    );
    s.nginx.finish();
}

#[test]
fn off_locations_and_subrequests_are_not_inspected() {
    let conf = Conf {
        server: "location /off { shrike off; proxy_pass http://127.0.0.1:UP; }\n        \
                 location /ssi { shrike on; ssi on; ssi_types *; }\n        \
                 location /inc { shrike on; proxy_pass http://127.0.0.1:UP; }"
            .into(),
        ..Conf::default()
    };
    // The upstream port is only known after start: patch it in.
    let env = Env::from_env();
    let dir = test_dir("subreq");
    let sock = dir.join("shriked.sock");
    let peer = Peer::start(&sock, PeerConfig::default()).expect("peer");
    let up = Upstream::start().expect("upstream");
    let conf = Conf {
        server: conf.server.replace("UP", &up.port.to_string()),
        ..conf
    };
    let nginx = Nginx::start(&env, &dir, &sock, up.port, &conf);
    let s = Setup {
        dir,
        peer,
        up,
        nginx,
    };
    wait_ready(&s, 1);
    fs::write(
        s.dir.join("html/ssi.html"),
        "<!--# include virtual=\"/inc/part\" -->\n",
    )
    .expect("ssi");
    let before = s.peer.stream_count();
    assert_eq!(get(&s, "/off/x", &[("x-shrike-test", "block")]).status, 200);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(s.peer.stream_count(), before, "shrike off: not sent");
    let r = get(&s, "/ssi.html", &[("x-test-id", "ssi")]);
    assert_eq!(r.status, 200);
    assert!(r.text().contains("upstream /inc/part"), "{}", r.text());
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        s.peer.stream_count(),
        before + 1,
        "the subrequest was not sent"
    );
    s.nginx.finish();
}

#[test]
fn real_ip_sets_the_client_address_and_keeps_the_peer() {
    let s = setup(
        "realip",
        &Conf {
            server: "set_real_ip_from 127.0.0.1;\n        real_ip_header X-Forwarded-For;".into(),
            ..Conf::default()
        },
    );
    let r = get(
        &s,
        "/r",
        &[("x-test-id", "rip"), ("X-Forwarded-For", "203.0.113.7")],
    );
    assert_eq!(r.status, 200);
    let seen = s.peer.request("rip").expect("seen");
    assert_eq!(
        seen.client.map(|a| a.ip().to_string()).as_deref(),
        Some("203.0.113.7")
    );
    assert_eq!(
        seen.peer.map(|a| a.ip().to_string()).as_deref(),
        Some("127.0.0.1")
    );
    s.nginx.finish();
}

#[test]
fn ping_is_answered_and_shutting_down_reconnects() {
    let s = setup("ping", &Conf::default());
    assert_eq!(
        get(&s, "/p", &[("x-shrike-test", "ping,block")]).status,
        403
    );
    assert!(
        s.peer.wait_for(Duration::from_secs(2), |o| o.pongs >= 1),
        "PONG"
    );
    // SHUTTING_DOWN: fail mode for the stream, then a new connection.
    let r = get(&s, "/sd", &[("x-shrike-test", "error=5")]);
    assert_eq!(r.status, 200);
    assert_eq!(field(&s.nginx.access_line("/sd"), 4), "unavailable");
    assert!(
        s.peer.wait_for(Duration::from_secs(3), |o| o.hellos >= 2),
        "reconnected"
    );
    s.nginx.finish();
}

/// The error log lines that contain `text`.
fn log_lines(s: &Setup, text: &str) -> Vec<String> {
    s.nginx
        .error_log()
        .lines()
        .filter(|l| l.contains(text))
        .map(str::to_string)
        .collect()
}

/// Spec 11.2 case 2: the daemon is stopped before nginx starts. Also spec
/// 14.3 step 6: nginx's log shows the fail mode at its default level
/// (`error`), and blocking resumes about 1 s after the daemon is back,
/// even after an outage long enough for the backoff to reach its cap.
#[test]
fn daemon_down_at_start_serves_under_the_fail_mode_then_recovers() {
    let mut s = setup_with("down", &Conf::default(), PeerConfig::default(), false);
    // The workers have started by now, so their counts started earlier.
    let started = Instant::now();
    for i in 0..5 {
        let r = get(&s, &format!("/d{i}"), &[("x-shrike-test", "block")]);
        assert_eq!(r.status, 200);
        assert!(
            r.elapsed < Duration::from_millis(100) + slack() / 3,
            "no waiting: {:?}",
            r.elapsed
        );
    }
    assert_eq!(field(&s.nginx.access_line("/d0"), 1), "fail_open");
    assert_eq!(field(&s.nginx.access_line("/d0"), 4), "unavailable");
    let down = log_lines(&s, "cannot connect to the daemon");
    assert_eq!(down.len(), 1, "logged once per outage: {down:?}");
    assert!(down[0].contains("[error]"), "{}", down[0]);

    // The fail-mode summary is written by the first fail-mode request at
    // least 10 s after the worker started.
    thread::sleep((started + Duration::from_secs(11)).saturating_duration_since(Instant::now()));
    assert_eq!(get(&s, "/d5", &[("x-shrike-test", "block")]).status, 200);
    let summary = log_lines(&s, "shrike: fail mode applied to");
    assert_eq!(summary.len(), 1, "{summary:?}");
    let line = &summary[0];
    assert!(line.contains("[error]"), "{line}");
    let sock = s.dir.join("shriked.sock");
    let tail = format!(
        " (daemon at unix:{}): 0 timeout, 6 unavailable, 0 overloaded, 0 error",
        sock.display()
    );
    let (head, rest) = line.split_once(" requests since ").expect("since");
    assert!(head.ends_with("applied to 6"), "{line}");
    let (since, rest) = rest.split_at(20);
    assert_eq!(rest, tail, "{line}");
    let shape: String = since
        .chars()
        .map(|c| if c.is_ascii_digit() { '9' } else { c })
        .collect();
    assert_eq!(shape, "9999-99-99T99:99:99Z", "RFC 3339 UTC: {line}");

    let restarted = Instant::now();
    s.peer.restart().expect("restart peer");
    // Backoff is at most 1 s (spec 8.4). If this flakes on a slow machine,
    // raise slack(), not the 1 s: the 1 s is the bound under test.
    let deadline = restarted + Duration::from_secs(1) + slack();
    while get(&s, "/back", &[("x-shrike-test", "block")]).status != 403 {
        assert!(
            Instant::now() < deadline,
            "blocking resumed within 1 s of the daemon's start"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let back = log_lines(&s, "s unreachable");
    assert_eq!(back.len(), 1, "{back:?}");
    assert!(back[0].contains("[error]"), "{}", back[0]);
    assert!(back[0].contains("ready (max streams"), "{}", back[0]);
    s.nginx.finish();
}

/// Runs `threads` clients in a loop until `stop`, collecting
/// (status, elapsed) per request.
fn load(
    port: u16,
    threads: usize,
    stop: &Arc<AtomicBool>,
    script: &'static str,
) -> Vec<thread::JoinHandle<Vec<(u16, Duration)>>> {
    (0..threads)
        .map(|_| {
            let stop = Arc::clone(stop);
            thread::spawn(move || {
                let mut out = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    match request(port, "GET", "/load", &[("x-shrike-test", script)], None) {
                        Ok(r) => out.push((r.status, r.elapsed)),
                        Err(_) => out.push((0, Duration::ZERO)),
                    }
                }
                out
            })
        })
        .collect()
}

/// Spec 11.2 case 1: the daemon is killed under load.
#[test]
fn daemon_killed_under_load() {
    let mut s = setup("killed", &Conf::default());
    let stop = Arc::new(AtomicBool::new(false));
    let workers = load(s.nginx.port, 4, &stop, "allow");
    thread::sleep(Duration::from_millis(500));
    s.peer.stop();
    thread::sleep(Duration::from_millis(1500));
    let restarted = Instant::now();
    s.peer.restart().expect("restart");
    // Backoff is at most 1 s (spec 8.4). If this flakes on a slow machine,
    // raise slack(), not the 1 s: the 1 s is the bound under test.
    let deadline = restarted + Duration::from_secs(1) + slack();
    while get(&s, "/resumed", &[("x-shrike-test", "block")]).status != 403 {
        assert!(
            Instant::now() < deadline,
            "service resumed within 1 s of the restart"
        );
        thread::sleep(Duration::from_millis(50));
    }
    thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::SeqCst);
    let results: Vec<(u16, Duration)> = workers
        .into_iter()
        .flat_map(|h| h.join().expect("load"))
        .collect();
    assert!(results.len() > 50, "load ran: {} requests", results.len());
    let bad: Vec<_> = results.iter().filter(|(st, _)| *st != 200).collect();
    assert!(bad.is_empty(), "every request passed: {bad:?}");
    let worst = results.iter().map(|(_, d)| *d).max().unwrap_or_default();
    assert!(
        worst < TIMEOUT + slack(),
        "no request waited longer than shrike_timeout: {worst:?}"
    );
    let log = s.nginx.access_log();
    assert!(
        log.iter().any(|l| l.contains("fail_open")),
        "the fail mode was applied"
    );
    s.nginx.finish();
}

/// Spec 11.2 case 3: nginx reloads under load.
#[test]
fn nginx_reload_under_load() {
    let conf = Conf {
        workers: 2,
        ..Conf::default()
    };
    let s = setup("reload", &conf);
    let stop = Arc::new(AtomicBool::new(false));
    let workers = load(s.nginx.port, 4, &stop, "allow");
    for _ in 0..3 {
        thread::sleep(Duration::from_millis(700));
        s.nginx.reload();
    }
    thread::sleep(Duration::from_millis(1000));
    stop.store(true, Ordering::SeqCst);
    let results: Vec<(u16, Duration)> = workers
        .into_iter()
        .flat_map(|h| h.join().expect("load"))
        .collect();
    assert!(results.len() > 50, "load ran: {} requests", results.len());
    let bad: Vec<_> = results.iter().filter(|(st, _)| *st != 200).collect();
    assert!(
        bad.is_empty(),
        "no request failed because of the module: {bad:?}"
    );
    // New workers connected after each reload.
    assert!(s.peer.observed(|o| o.hellos) >= 2 + 3 * 2);
    // And they inspect: blocking works after the reloads.
    assert_eq!(get(&s, "/after", &[("x-shrike-test", "block")]).status, 403);
    s.nginx.finish();
}

/// The daemon restarted (a new instance) while nginx keeps running.
#[test]
fn daemon_restart_reconnects_every_connection() {
    let conf = Conf {
        http: "shrike_connections 3;".into(),
        ..Conf::default()
    };
    let mut s = setup("connections", &conf);
    assert!(
        s.peer
            .wait_for(Duration::from_secs(5), |o| o.hellos >= 3 && o.open >= 3)
    );
    s.peer.stop();
    s.peer.restart().expect("restart");
    assert!(
        s.peer.wait_for(Duration::from_secs(6), |o| o.open >= 3),
        "all three reconnected"
    );
    s.nginx.finish();
}

#[test]
fn invalid_directives_are_rejected_by_nginx_t() {
    let env = Env::from_env();
    let cases = [
        ("shrike_site Bad_Name;", "invalid shrike_site \"Bad_Name\""),
        ("shrike_site -x;", "invalid shrike_site"),
        (
            "shrike_fail_mode maybe;",
            "invalid shrike_fail_mode \"maybe\": use open or closed",
        ),
        ("shrike_timeout 0;", "invalid shrike_timeout 0"),
        ("shrike_connections 0;", "invalid shrike_connections 0"),
        ("shrike_connections 99;", "invalid shrike_connections 99"),
    ];
    for (line, expected) in cases {
        let dir = test_dir("conf");
        let sock = dir.join("s.sock");
        let path = write_conf(
            &env,
            &dir,
            1,
            &sock,
            1,
            &Conf {
                // Location-level directives go into the server block, which
                // overrides the generated http-level defaults.
                http: if line.starts_with("shrike_connections") {
                    line.into()
                } else {
                    String::new()
                },
                server: if line.starts_with("shrike_connections") {
                    String::new()
                } else {
                    line.into()
                },
                ..Conf::default()
            },
        );
        let (ok, out) = Nginx::test_conf(&env, &dir, &path);
        assert!(!ok, "{line} accepted");
        assert!(out.contains(expected), "{line}: {out}");
    }
    // shrike_socket must be an address nginx can parse.
    let dir = test_dir("conf-socket");
    let path = write_conf(
        &env,
        &dir,
        1,
        std::path::Path::new("/s.sock"),
        1,
        &Conf::default(),
    );
    let text = fs::read_to_string(&path)
        .expect("conf")
        .replace("shrike_socket unix:/s.sock;", "shrike_socket nonsense:1:2;");
    fs::write(&path, text).expect("conf");
    let (ok, out) = Nginx::test_conf(&env, &dir, &path);
    assert!(!ok);
    assert!(out.contains("invalid shrike_socket"), "{out}");
    // The minimal configuration is valid (spec 8.2).
    let dir = test_dir("conf-ok");
    let path = write_conf(
        &env,
        &dir,
        free_port(),
        std::path::Path::new("/s.sock"),
        1,
        &Conf::default(),
    );
    let (ok, out) = Nginx::test_conf(&env, &dir, &path);
    assert!(ok, "{out}");
}

#[test]
fn request_headers_nginx_hashes_to_zero_are_inspected() {
    // A header name of invalid characters gets hash 0 in nginx under
    // `ignore_invalid_headers off`, and the proxy still forwards it: the
    // daemon must see it too (C2 rule 4).
    let s = setup(
        "hash0",
        &Conf {
            server: "ignore_invalid_headers off;".into(),
            ..Conf::default()
        },
    );
    let r = get(&s, "/h", &[("x-test-id", "hash0"), ("_", "evil-payload")]);
    assert_eq!(r.status, 200);
    let seen = s.peer.request("hash0").expect("seen");
    assert_eq!(seen.header("_"), Some(&b"evil-payload"[..]));
    s.nginx.finish();
}

#[test]
fn grpc_requests_are_inspected_on_headers_only() {
    // Spec 8.5: on NEED_BODY a gRPC call gets an empty REQ_BODY flagged last
    // and truncated, without the module reading its body.
    let s = setup("grpc", &Conf::default());
    let mark = upstream_mark(&s);
    let body = body_of(5000);
    let ct = ("Content-Type", "application/grpc+proto");
    let r = post(
        &s,
        "/pkg.Svc/Call",
        &[("x-test-id", "g1"), ("x-shrike-test", "body=1000"), ct],
        &body,
    );
    assert_eq!(r.status, 200);
    assert!(
        r.text()
            .contains(&format!("body_len=5000 body_fnv={:016x}", fnv(&body))),
        "{}",
        r.text()
    );
    let seen = s.peer.request("g1").expect("seen");
    assert!(seen.body.is_empty());
    assert_eq!(seen.body_frames, 1);
    assert!(seen.body_last && seen.body_truncated);

    let r = post(
        &s,
        "/pkg.Svc/Evil",
        &[
            ("x-test-id", "g2"),
            ("x-shrike-test", "body=1000,block"),
            ct,
        ],
        &body,
    );
    assert_eq!(r.status, 403);
    assert!(s.peer.request("g2").expect("seen").body.is_empty());
    assert_eq!(
        upstream_targets_since(&s, mark),
        ["/pkg.Svc/Call"],
        "only the allowed call reached the upstream"
    );
    s.nginx.finish();
}

/// Sends a request's head and the first part of its body, not the rest.
fn start_upload(port: u16, id: &str, script: &str, len: usize, first: &[u8]) -> TcpStream {
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let head = format!(
        "POST /up HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nx-test-id: {id}\r\n\
         x-shrike-test: {script}\r\nContent-Length: {len}\r\n\r\n"
    );
    c.write_all(head.as_bytes()).expect("head");
    c.write_all(first).expect("first part");
    c
}

#[test]
fn the_body_goes_to_the_daemon_before_the_upload_ends() {
    // The module sends the first `limit` bytes as soon as it has them: the
    // verdict does not wait for the rest of the upload.
    let s = setup("early", &Conf::default());
    let body = body_of(10_000);

    // BLOCK while the client stalls: answered at once.
    let mut c = start_upload(
        s.nginx.port,
        "e-block",
        "body=1000,block",
        10_000,
        &body[..2000],
    );
    // Read the block page, not to EOF: nginx then lingers to drain the
    // upload the client never finishes.
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while !raw.ends_with(b"</html>\n") {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.ends_with("</html>\n"), "{text}");
    assert!(
        started.elapsed() < TIMEOUT + slack(),
        "answered while the upload stalls: {:?}",
        started.elapsed()
    );
    drop(c);
    let seen = s.peer.request("e-block").expect("seen");
    assert_eq!(seen.body, body[..1000]);
    assert!(seen.body_last && seen.body_truncated);

    // ALLOW while the client stalls: the daemon has decided; the upstream
    // gets the request once the whole body is there.
    let mut c = start_upload(s.nginx.port, "e-allow", "body=1000", 10_000, &body[..2000]);
    assert!(
        s.peer
            .wait_for(Duration::from_secs(5), |o| o.streams.iter().any(|x| {
                x.test_id().as_deref() == Some("e-allow") && x.verdict_id.is_some()
            })),
        "verdict sent while the upload stalls"
    );
    let hits = s.up.hits();
    thread::sleep(Duration::from_millis(100));
    assert_eq!(s.up.hits(), hits, "the upstream waits for the whole body");
    c.write_all(&body[2000..]).expect("rest");
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).expect("response");
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(
        text.contains(&format!("body_len=10000 body_fnv={:016x}", fnv(&body))),
        "{text}"
    );
    let seen = s.peer.request("e-allow").expect("seen");
    assert_eq!(seen.body, body[..1000]);
    assert!(seen.body_truncated);
    s.nginx.finish();
}

#[test]
fn unix_socket_listeners_send_no_peer_address() {
    // C2 rule 10: without an IP peer the peer is "no address", never the
    // real-IP client address.
    let path = std::env::temp_dir().join(format!("shrike-e2e-{}-http.sock", std::process::id()));
    let _ = fs::remove_file(&path);
    let s = setup(
        "unixlisten",
        &Conf {
            server: format!(
                "listen unix:{};\n        set_real_ip_from unix:;\n        \
                 real_ip_header X-Forwarded-For;",
                path.display()
            ),
            ..Conf::default()
        },
    );
    let mut c = UnixStream::connect(&path).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    c.write_all(
        b"GET /u HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nx-test-id: unix\r\n\
          X-Forwarded-For: 203.0.113.9\r\n\r\n",
    )
    .expect("request");
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).expect("response");
    assert!(raw.starts_with(b"HTTP/1.1 200"));
    let seen = s.peer.request("unix").expect("seen");
    assert_eq!(
        seen.client.map(|a| a.ip().to_string()).as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(seen.peer, None);
    s.nginx.finish();
    let _ = fs::remove_file(&path);
}
