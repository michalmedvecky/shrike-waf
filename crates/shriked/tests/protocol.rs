//! The connector protocol as the daemon serves it (spec 5.4, contract C2),
//! driven by a scripted connector, including failure case 9 of spec 11.2
//! (malformed frames) and connector disconnects.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use shrike_core::TransactionId;
use shrike_proto::{Action, ErrorCode, frame_type};

fn block_site() -> String {
    noop_yaml("nb", "{verdict: block}") + &policy_yaml("  - {config: nb, mode: block}\n", "")
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_and_version_negotiation() {
    let d = TestDaemon::start(&[]).await;
    let mode = std::fs::metadata(d.socket()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    let mut c = Connector::connect(d.socket()).await;
    assert_eq!(
        c.hello(7).await,
        In::HelloAck {
            version: 1,
            instance: b"test".to_vec(),
            max_streams: 4096
        }
    );
    let mut c = Connector::connect(d.socket()).await;
    assert_eq!(
        c.hello(0).await,
        In::Error {
            stream: 0,
            code: ErrorCode::UNSUPPORTED_VERSION
        }
    );
    assert_eq!(c.recv().await, In::Closed);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_site_allows_and_counts() {
    let d = TestDaemon::start(&[]).await;
    let mut c = d.connect().await;
    let v = c.get(1, "shop").await;
    assert_eq!(v.action(), Action::Allow);
    // The reason tells the operator why nothing was inspected (#63 M3).
    assert!(
        matches!(&v, In::Verdict { reason, .. } if reason == "unknown_site"),
        "{v:?}"
    );
    assert_eq!(d.daemon().stats().unknown_site.load(Ordering::Relaxed), 1);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn block_verdict_with_status_reason_and_id() {
    let d = TestDaemon::start(&[("a.yaml", &block_site())]).await;
    let mut c = d.connect().await;
    let v = c.get(1, "anything").await;
    let In::Verdict {
        stream,
        action,
        status,
        id,
        score,
        reason,
        body_limit,
    } = v
    else {
        panic!("{v:?}")
    };
    assert_eq!(
        (stream, action, status, score, body_limit),
        (1, Action::Block, 403, 100, 0)
    );
    assert_eq!(reason, "noop.block");
    let id = TransactionId::from_bytes(id).to_string();
    assert_eq!(id.len(), 26);
    // Next stream, new id.
    let In::Verdict { id: id2, .. } = c.get(2, "x").await else {
        panic!()
    };
    assert_ne!(TransactionId::from_bytes(id2).to_string(), id);
    let rec = d.recorder.0.lock().unwrap().clone();
    assert_eq!(rec.len(), 2);
    assert!(
        rec.iter()
            .all(|(rev, a)| *rev == 1 && *a == shrike_core::Action::Block)
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn need_body_then_verdict() {
    let files = noop_yaml("body", "{verdict: block, phases: [request_body]}")
        + &policy_yaml("  - {config: body, mode: block}\n", "")
            .replace("engines:", "body: {max_bytes: 10}\nengines:");
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let mut c = d.connect().await;
    // Without a body: no NEED_BODY, and the engine never runs.
    assert_eq!(c.get(1, "s").await.action(), Action::Allow);
    c.send(&req_headers(3, "s", true)).await;
    let v = c.recv().await;
    assert!(
        matches!(
            v,
            In::Verdict {
                action: Action::NeedBody,
                body_limit: 10,
                stream: 3,
                ..
            }
        ),
        "{v:?}"
    );
    c.send(&req_body(3, b"abc", false)).await;
    c.send(&req_body(3, b"defghijklmnop", true)).await;
    let v = c.recv().await;
    assert!(
        matches!(
            v,
            In::Verdict {
                action: Action::Block,
                status: 403,
                stream: 3,
                ..
            }
        ),
        "{v:?}"
    );
    d.stop().await;
}

/// Spec 3.6: the deadline is paused while the connector uploads the body.
/// A body slower than the deadline still gets the engines' verdict.
#[tokio::test(flavor = "multi_thread")]
async fn slow_body_does_not_spend_the_deadline() {
    let files = noop_yaml("body", "{verdict: block, phases: [request_body]}")
        + &policy_yaml(
            "  - {config: body, mode: block}\n",
            "deadline_ms: 20\nfail_mode: closed\n",
        );
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let mut c = d.connect().await;
    c.send(&req_headers(1, "s", true)).await;
    assert_eq!(c.recv().await.action(), Action::NeedBody);
    // The body arrives in pieces 100 ms apart, 500 ms in all: 25 times the
    // deadline and longer than the body wait (300 ms in tests), which is an
    // idle limit that each frame restarts.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.send(&req_body(1, b"a=1&", false)).await;
    }
    c.send(&req_body(1, b"b=2", true)).await;
    let v = c.recv().await;
    assert!(
        matches!(
            &v,
            In::Verdict {
                action: Action::Block,
                status: 403,
                ..
            }
        ),
        "{v:?}"
    );
    assert_eq!(d.daemon().stats().failures("deadline"), 0);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn body_that_never_arrives_gets_the_fail_mode_after_the_body_wait() {
    let files = noop_yaml("body", "{verdict: block, phases: [request_body]}")
        + &policy_yaml(
            "  - {config: body, mode: block}\n",
            "deadline_ms: 50\nfail_mode: closed\n",
        );
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let mut c = d.connect().await;
    c.send(&req_headers(1, "s", true)).await;
    assert_eq!(c.recv().await.action(), Action::NeedBody);
    let t = Instant::now();
    let v = c.recv().await;
    let waited = t.elapsed();
    // test_limits: body_wait is 300 ms.
    assert!(
        waited >= Duration::from_millis(280) && waited < Duration::from_millis(1500),
        "{waited:?}"
    );
    let In::Verdict {
        action,
        status,
        reason,
        ..
    } = v
    else {
        panic!("{v:?}")
    };
    assert_eq!(
        (action, status, reason.as_str()),
        (Action::Block, 503, "deadline")
    );
    // A late body frame for the finished stream is ignored.
    c.send(&req_body(1, b"late", true)).await;
    assert_eq!(c.get(2, "s").await.stream(), 2);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ping_abort_and_body_before_need_body() {
    let files = noop_yaml("slow", "{delay_ms: 200}")
        + &policy_yaml("  - {config: slow, mode: block}\n", "deadline_ms: 500\n");
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let mut c = d.connect().await;
    c.send(&common::encode(&shrike_proto::Frame {
        stream_id: 9,
        payload: shrike_proto::Payload::Ping(*b"12345678"),
    }))
    .await;
    assert_eq!(
        c.recv().await,
        In::Pong {
            stream: 9,
            data: *b"12345678"
        }
    );
    // ABORT: nothing more is sent for the stream.
    c.send(&req_headers(1, "s", false)).await;
    c.send(&abort(1)).await;
    // REQ_BODY before NEED_BODY ends that stream with PROTOCOL_ERROR.
    c.send(&req_headers(2, "s", true)).await;
    c.send(&req_body(2, b"x", true)).await;
    assert_eq!(
        c.recv().await,
        In::Error {
            stream: 2,
            code: ErrorCode::PROTOCOL_ERROR
        }
    );
    // The connection still works, and stream 1 never answers.
    assert_eq!(c.get(3, "s").await.stream(), 3);
    assert_eq!(c.recv_within(Duration::from_millis(300)).await, In::Timeout);
    assert_eq!(d.daemon().stats().aborted.load(Ordering::Relaxed), 1);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stream_limit_answers_overloaded() {
    let files = noop_yaml("slow", "{delay_ms: 200}")
        + &policy_yaml("  - {config: slow, mode: block}\n", "deadline_ms: 500\n");
    let d = TestDaemon::start_with(&[("a.yaml", &files)], |c| {
        c.connector.max_streams_per_connection = 2
    })
    .await;
    let mut c = Connector::connect(d.socket()).await;
    assert!(matches!(
        c.hello(1).await,
        In::HelloAck { max_streams: 2, .. }
    ));
    for s in 1..=3 {
        c.send(&req_headers(s, "s", false)).await;
    }
    assert_eq!(
        c.recv().await,
        In::Error {
            stream: 3,
            code: ErrorCode::OVERLOADED
        }
    );
    let mut got = vec![c.recv().await.stream(), c.recv().await.stream()];
    got.sort();
    assert_eq!(got, [1, 2]);
    d.stop().await;
}

/// Failure case 9: each malformed input closes its own connection within
/// 100 ms; a stream in flight on another connection still gets its verdict.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_frames_close_only_that_connection() {
    let files = noop_yaml("slow", "{delay_ms: 300}")
        + &policy_yaml("  - {config: slow, mode: block}\n", "deadline_ms: 1000\n");
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let mut good = d.connect().await;
    good.send(&req_headers(1, "s", false)).await;

    let mut bad_magic = hello_frame(1);
    bad_magic[16] = b'X';
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("reserved bytes", {
            let mut h = raw_header(0, frame_type::PING, 0, 0);
            h[6] = 1;
            h
        }),
        (
            "payload too large",
            raw_header(2 << 20, frame_type::REQ_BODY, 0, 1),
        ),
        (
            "reserved type",
            raw_header(0, frame_type::RESP_HEADERS, 0, 1),
        ),
        ("unknown type", raw_header(0, 0x33, 0, 1)),
        ("bad magic", bad_magic),
        ("garbage", vec![0xff; 64]),
    ];
    let after_hello: Vec<(&str, Vec<u8>)> = vec![
        (
            "verdict from connector",
            raw_header(0, frame_type::VERDICT, 0, 1),
        ),
        ("headers on stream 0", {
            let mut f = req_headers(1, "s", false);
            f[8..16].fill(0);
            f
        }),
        ("second hello", hello_frame(1)),
        (
            "stream id not increasing",
            [req_headers(5, "s", false), req_headers(4, "s", false)].concat(),
        ),
        ("short payload", {
            let mut f = req_headers(1, "s", false);
            let n = f.len() as u32 - 20;
            f[0..4].copy_from_slice(&n.to_le_bytes());
            f.truncate(16 + n as usize);
            f
        }),
    ];
    for (name, bytes) in cases.drain(..) {
        let mut c = Connector::connect(d.socket()).await;
        c.try_send(&bytes).await;
        let t = Instant::now();
        let frames = c.until_closed(Duration::from_secs(2)).await;
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{name}: {:?}",
            t.elapsed()
        );
        assert!(
            frames.iter().all(|f| matches!(
                f,
                In::Error {
                    stream: 0,
                    code: ErrorCode::PROTOCOL_ERROR
                }
            )),
            "{name}: {frames:?}"
        );
    }
    for (name, bytes) in after_hello {
        let mut c = d.connect().await;
        c.try_send(&bytes).await;
        let t = Instant::now();
        let frames = c.until_closed(Duration::from_secs(2)).await;
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{name}: {:?}",
            t.elapsed()
        );
        assert!(
            frames.iter().all(|f| matches!(
                f,
                In::Error {
                    stream: 0,
                    code: ErrorCode::PROTOCOL_ERROR
                } | In::Verdict { .. }
            )),
            "{name}: {frames:?}"
        );
    }
    let v = good.recv().await;
    assert!(
        matches!(
            v,
            In::Verdict {
                stream: 1,
                action: Action::Allow,
                ..
            }
        ),
        "{v:?}"
    );
    assert!(d.daemon().stats().protocol_errors.load(Ordering::Relaxed) >= 11);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn half_frames_and_silent_connections_time_out() {
    let d = TestDaemon::start(&[]).await;
    // No HELLO at all.
    let mut c = Connector::connect(d.socket()).await;
    let t = Instant::now();
    c.until_closed(Duration::from_secs(3)).await;
    let e = t.elapsed();
    assert!(
        e >= Duration::from_millis(250) && e < Duration::from_secs(2),
        "{e:?}"
    );
    // Half a frame after HELLO.
    let mut c = d.connect().await;
    let f = req_headers(1, "s", false);
    c.send(&f[..20]).await;
    let t = Instant::now();
    let frames = c.until_closed(Duration::from_secs(3)).await;
    let e = t.elapsed();
    assert!(
        e >= Duration::from_millis(250) && e < Duration::from_secs(2),
        "{e:?} {frames:?}"
    );
    // An idle connection with no partial frame stays open.
    let mut c = d.connect().await;
    assert_eq!(c.recv_within(Duration::from_millis(600)).await, In::Timeout);
    assert_eq!(c.get(1, "s").await.action(), Action::Allow);
    d.stop().await;
}

/// Review R3: a connector that stops reading cannot pin its connection.
#[tokio::test(flavor = "multi_thread")]
async fn connector_that_stops_reading_is_disconnected() {
    let d = TestDaemon::start(&[]).await;
    let mut c = d.connect().await;
    let ping = encode(&shrike_proto::Frame {
        stream_id: 0,
        payload: shrike_proto::Payload::Ping([7; 8]),
    });
    let many: Vec<u8> = ping
        .iter()
        .copied()
        .cycle()
        .take(ping.len() * 20_000)
        .collect();
    // Never read the PONGs. The write may block once both socket buffers
    // and the daemon's queue are full, until the daemon gives up.
    let _ = tokio::time::timeout(Duration::from_secs(5), c.try_send(&many)).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        c.try_send(&raw_header(0, 0xee, 0, 0)),
    )
    .await;
    let t = Instant::now();
    while d.daemon().stats().connections() > 0 {
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "connection still open"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rest = c.until_closed(Duration::from_secs(3)).await;
    assert_ne!(rest.last(), Some(&In::Timeout), "connection still open");
    // Other connectors are unaffected.
    let mut c = d.connect().await;
    assert_eq!(c.get(1, "s").await.action(), Action::Allow);
    d.stop().await;
}

/// Review R1: the frame timeout runs per frame. A busy connection whose
/// reads always end inside the next frame stays open, as long as every
/// frame completes in time.
#[tokio::test(flavor = "multi_thread")]
async fn frames_split_across_reads_do_not_time_out() {
    let d = TestDaemon::start(&[]).await;
    let mut c = d.connect().await;
    let ping = |n: u8| {
        encode(&shrike_proto::Frame {
            stream_id: 0,
            payload: shrike_proto::Payload::Ping([n; 8]),
        })
    };
    let frames = 20u8; // 20 x 50 ms = 1 s, the frame timeout is 300 ms
    let mut wire = Vec::new();
    for n in 0..=frames {
        wire.extend_from_slice(&ping(n));
    }
    let len = ping(0).len();
    // Each write ends 10 bytes into the next frame.
    let mut sent = 0;
    for n in 0..frames as usize {
        let end = (n + 1) * len + 10;
        c.send(&wire[sent..end]).await;
        sent = end;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    c.send(&wire[sent..]).await;
    for n in 0..=frames {
        let f = c.recv().await;
        assert_eq!(
            f,
            In::Pong {
                stream: 0,
                data: [n; 8]
            },
            "frame {n}"
        );
    }
    assert_eq!(
        d.daemon().stats().protocol_errors.load(Ordering::Relaxed),
        0
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_disconnects_mid_stream() {
    let files = noop_yaml(
        "slow",
        "{delay_ms: 100, phases: [request_headers, request_body]}",
    ) + &policy_yaml("  - {config: slow, mode: block}\n", "deadline_ms: 500\n");
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    for _ in 0..20 {
        let mut c = d.connect().await;
        c.send(&req_headers(1, "s", false)).await;
        c.send(&req_headers(2, "s", true)).await;
        drop(c);
    }
    // Waiting for a body when the connector goes away.
    let files2 = noop_yaml("body", "{phases: [request_body]}")
        + &policy_yaml("  - {config: body, mode: block}\n", "deadline_ms: 500\n");
    d.write("a.yaml", &files2);
    d.daemon().reload().await.unwrap();
    let mut c = d.connect().await;
    c.send(&req_headers(1, "s", true)).await;
    assert_eq!(c.recv().await.action(), Action::NeedBody);
    c.send(&req_body(1, b"part", false)).await;
    drop(c);
    let stats = d.daemon().stats().clone();
    let t = Instant::now();
    while stats.streams_in_flight.load(Ordering::Relaxed) != 0 || stats.connections() != 0 {
        assert!(t.elapsed() < Duration::from_secs(2), "streams {:?}", stats);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut c = d.connect().await;
    c.send(&req_headers(1, "s", true)).await;
    assert_eq!(c.recv().await.action(), Action::NeedBody);
    c.send(&req_body(1, b"", true)).await;
    assert_eq!(c.recv().await.action(), Action::Allow);
    d.stop().await;
}

/// Graceful stop (spec 6.1, C2 rule 21): streams in flight get their
/// verdict, new streams get SHUTTING_DOWN, then the connection closes.
#[tokio::test(flavor = "multi_thread")]
async fn graceful_stop_drains_streams() {
    let files = noop_yaml("slow", "{delay_ms: 200, verdict: block}")
        + &policy_yaml("  - {config: slow, mode: block}\n", "deadline_ms: 1000\n");
    let d = TestDaemon::start(&[("a.yaml", &files)]).await;
    let socket = d.socket().to_owned();
    let mut c = d.connect().await;
    c.send(&req_headers(1, "s", false)).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let stop = tokio::spawn(d.stop());
    tokio::time::sleep(Duration::from_millis(30)).await;
    c.send(&req_headers(2, "s", false)).await;
    let frames = c.until_closed(Duration::from_secs(3)).await;
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert!(
        frames.contains(&In::Error {
            stream: 2,
            code: ErrorCode::SHUTTING_DOWN
        }),
        "{frames:?}"
    );
    assert!(
        frames.iter().any(|f| matches!(
            f,
            In::Verdict {
                stream: 1,
                action: Action::Block,
                ..
            }
        )),
        "{frames:?}"
    );
    stop.await.unwrap();
    assert!(!socket.exists());
    assert!(tokio::net::UnixStream::connect(&socket).await.is_err());
}
