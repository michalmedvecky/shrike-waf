//! Failure injection cases 4 to 7 of spec 11.2, through the protocol with a
//! scripted connector and the `noop` engine.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use shrike_proto::Action;

fn site(spec: &str, site_extra: &str) -> String {
    noop_yaml("e", spec) + &policy_yaml("  - {config: e, mode: block}\n", site_extra)
}

/// Case 6: an engine slower than the deadline gets the fail mode at the
/// deadline, `open` and `closed`.
#[tokio::test(flavor = "multi_thread")]
async fn slow_engine_gets_the_fail_mode_at_the_deadline() {
    let d = TestDaemon::start(&[(
        "a.yaml",
        &site("{delay_ms: 2000, verdict: block}", "deadline_ms: 30\n"),
    )])
    .await;
    let mut c = d.connect().await;
    let t = Instant::now();
    let v = c.get(1, "s").await;
    let e = t.elapsed();
    assert!(
        e >= Duration::from_millis(25) && e < Duration::from_millis(300),
        "{e:?}"
    );
    let In::Verdict { action, reason, .. } = &v else {
        panic!("{v:?}")
    };
    assert_eq!((*action, reason.as_str()), (Action::Allow, "deadline"));

    d.write(
        "a.yaml",
        &site(
            "{delay_ms: 2000, verdict: block}",
            "deadline_ms: 30\nfail_mode: closed\n",
        ),
    );
    assert_eq!(d.daemon().reload().await.unwrap().revision, 2);
    let t = Instant::now();
    let v = c.get(2, "s").await;
    assert!(
        t.elapsed() < Duration::from_millis(300),
        "{:?}",
        t.elapsed()
    );
    assert!(
        matches!(
            &v,
            In::Verdict {
                action: Action::Block,
                status: 503,
                ..
            }
        ),
        "{v:?}"
    );
    d.recorded(2).await;
    let s = d.daemon().stats();
    assert_eq!(s.failures("deadline"), 2);
    assert_eq!((s.requests("fail_open"), s.requests("fail_closed")), (1, 1));
    d.stop().await;
}

/// Case 6 under load: many concurrent slow streams all answer near the
/// deadline.
#[tokio::test(flavor = "multi_thread")]
async fn many_slow_streams_all_answer_at_the_deadline() {
    let d = TestDaemon::start(&[("a.yaml", &site("{delay_ms: 1000}", "deadline_ms: 50\n"))]).await;
    let mut c = d.connect().await;
    let t = Instant::now();
    for s in 1..=500 {
        c.send(&req_headers(s, "s", false)).await;
    }
    for _ in 0..500 {
        assert_eq!(c.recv().await.action(), Action::Allow);
    }
    assert!(
        t.elapsed() < Duration::from_millis(1000),
        "{:?}",
        t.elapsed()
    );
    // Every answer arrived above; the last ones may still be counting.
    d.recorded(500).await;
    assert_eq!(d.daemon().stats().requests("fail_open"), 500);
    d.stop().await;
}

/// Case 7: an engine that panics on every call. The daemon stays up and
/// every transaction gets the fail mode.
#[tokio::test(flavor = "multi_thread")]
async fn panicking_engine_gets_the_fail_mode_and_the_daemon_stays_up() {
    quiet_injected_panics();
    let d = TestDaemon::start(&[(
        "a.yaml",
        &site(
            "{panic_rate: 1.0, phases: [request_headers, log]}",
            "fail_mode: closed\n",
        ),
    )])
    .await;
    let mut conns = Vec::new();
    for _ in 0..4 {
        conns.push(d.connect().await);
    }
    let mut tasks = Vec::new();
    for mut c in conns {
        tasks.push(tokio::spawn(async move {
            for s in 1..=100 {
                let v = c.get(s, "s").await;
                let In::Verdict {
                    action,
                    status,
                    reason,
                    ..
                } = &v
                else {
                    panic!("{v:?}")
                };
                assert_eq!(
                    (*action, *status, reason.as_str()),
                    (Action::Block, 503, "engine_error")
                );
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    d.recorded(400).await;
    let s = d.daemon().stats();
    assert_eq!(s.failures("engine_error"), 400);
    // Still serving after the panics, on a new connection too.
    d.write("a.yaml", &site("{verdict: block}", ""));
    d.daemon().reload().await.unwrap();
    let mut c = d.connect().await;
    assert!(matches!(
        c.get(1, "s").await,
        In::Verdict {
            action: Action::Block,
            status: 403,
            ..
        }
    ));
    d.stop().await;
}

/// Case 5: an invalid config is rejected and the running configuration
/// keeps serving.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_config_is_rejected_and_the_old_one_keeps_serving() {
    let d = TestDaemon::start(&[("a.yaml", &site("{verdict: block}", ""))]).await;
    let mut c = d.connect().await;
    assert_eq!(c.get(1, "s").await.action(), Action::Block);
    for (bad, stream) in [
        site("{verdict: maybe}", ""),                 // engine rejects its spec
        site("{verdict: block}", "deadline_ms: 0\n"), // out of range
        site("{verdict: block}", "policy_typo: x\n"), // unknown key
        "kind: Site\nname: default\npolicy: nowhere\n".to_owned(), // dangling reference
        "kind: Site\nname: default\n  bad: [yaml\n".to_owned(), // not YAML
    ]
    .into_iter()
    .zip(2..)
    {
        d.write("a.yaml", &bad);
        let e = d.daemon().reload().await.unwrap_err();
        assert!(e.to_string().contains("a.yaml line "), "{e}");
        assert_eq!(d.daemon().manager().revision(), 1);
        assert_eq!(c.get(stream, "s").await.action(), Action::Block);
    }
    d.stop().await;
}

/// Case 4: configuration changes under load. No request is dropped, and
/// every transaction runs entirely on the old or the new revision: its
/// action is the one its revision prescribes.
#[tokio::test(flavor = "multi_thread")]
async fn config_swap_under_load() {
    let blocking = site(
        "{verdict: block, phases: [request_headers, request_body]}",
        "",
    );
    let allowing = site(
        "{verdict: allow, phases: [request_headers, request_body]}",
        "",
    );
    let d = TestDaemon::start(&[("a.yaml", &blocking)]).await;
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mut c = d.connect().await;
        let (stop, sent) = (stop.clone(), sent.clone());
        tasks.push(tokio::spawn(async move {
            let mut s = 0u64;
            let mut got = 0u64;
            while !stop.load(Ordering::Relaxed) {
                // Half the requests carry a body, so a swap can fall
                // between the headers and the body phase.
                s += 1;
                let body = s.is_multiple_of(2);
                c.send(&req_headers(s, "s", body)).await;
                sent.fetch_add(1, Ordering::Relaxed);
                let v = c.recv().await;
                let v = if body && v.action() == Action::NeedBody {
                    c.send(&req_body(s, b"a=1", true)).await;
                    c.recv().await
                } else {
                    v
                };
                assert_eq!(v.stream(), s);
                assert!(matches!(v.action(), Action::Allow | Action::Block), "{v:?}");
                got += 1;
            }
            got
        }));
    }
    // Swap the configuration back and forth while the load runs.
    let mut expected: HashMap<u64, shrike_core::Action> = HashMap::new();
    expected.insert(1, shrike_core::Action::Block);
    for i in 0u32..20 {
        let (text, action) = if i.is_multiple_of(2) {
            (&allowing, shrike_core::Action::Allow)
        } else {
            (&blocking, shrike_core::Action::Block)
        };
        d.write("a.yaml", text);
        let r = d.daemon().reload().await.unwrap();
        expected.insert(r.revision, action);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let mut answered = 0;
    for t in tasks {
        answered += t.await.unwrap();
    }
    assert_eq!(
        answered,
        sent.load(Ordering::Relaxed),
        "a request was dropped"
    );
    d.recorded(answered).await;
    let records = d.recorder.0.lock().unwrap().clone();
    assert_eq!(records.len() as u64, answered);
    let mut revisions_seen = std::collections::BTreeSet::new();
    for (revision, action) in &records {
        assert_eq!(expected.get(revision), Some(action), "revision {revision}");
        revisions_seen.insert(*revision);
    }
    assert!(
        revisions_seen.len() > 5,
        "load did not span the swaps: {revisions_seen:?}"
    );
    d.stop().await;
}
