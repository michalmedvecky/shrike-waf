//! The `shriked` binary: starts from a minimal config, logs JSON lines,
//! serves the admin API with a generated token, reloads on `SIGHUP`, and
//! stops cleanly on `SIGTERM` (spec 6.1, 6.2, 6.9).

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::*;
use shrike_proto::Action;

fn signal(child: &Child, name: &str) {
    let ok = Command::new("kill")
        .arg(format!("-{name}"))
        .arg(child.id().to_string())
        .status()
        .unwrap()
        .success();
    assert!(ok, "kill -{name} failed");
}

/// Waits for a log line containing `needle`; returns every line read so far.
fn wait_for(lines: &mpsc::Receiver<String>, seen: &mut Vec<String>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    if seen.iter().any(|l| l.contains(needle)) {
        return;
    }
    while let Ok(l) = lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        let found = l.contains(needle);
        seen.push(l);
        if found {
            return;
        }
    }
    panic!("no log line with {needle:?}; got:\n{}", seen.join("\n"));
}

fn wait_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "socket {} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_serves_reloads_and_stops() {
    let dir = testdir();
    let socket = dir.join("s.sock");
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let config = dir.join("shriked.yaml");
    let token_file = dir.join("etc").join("api-token");
    std::fs::write(
        &config,
        format!(
            "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  listen: 127.0.0.1:0\n  token_file: {}\n",
            socket.display(),
            resources.display(),
            dir.join("state").display(),
            token_file.display()
        ),
    )
    .unwrap();
    let site = |verdict: &str| {
        noop_yaml("e", &format!("{{verdict: {verdict}}}"))
            + &policy_yaml("  - {config: e, mode: block}\n", "")
    };
    std::fs::write(resources.join("a.yaml"), site("allow")).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--config")
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, lines) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for l in BufReader::new(stdout).lines() {
            if tx.send(l.unwrap()).is_err() {
                break;
            }
        }
    });
    let mut seen = Vec::new();
    wait_for(&lines, &mut seen, "shriked started");
    wait_socket(&socket);

    let mut c = Connector::connect(&socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { version: 1, .. }));
    assert_eq!(c.get(1, "s").await.action(), Action::Allow);

    // The admin API runs with a generated token (spec 6.2).
    wait_for(&lines, &mut seen, "admin API listening");
    let listen = seen
        .iter()
        .find(|l| l.contains("admin API listening"))
        .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["listen"].as_str().map(str::to_owned))
        .unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    assert_eq!(token.trim().len(), 64);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&token_file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let get = |path: &str, auth: &str| {
        let mut s = std::net::TcpStream::connect(&listen).unwrap();
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: {listen}\r\n{auth}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    assert!(get("/healthz", "").starts_with("HTTP/1.1 200"));
    assert!(get("/v1/status", "").starts_with("HTTP/1.1 401"));
    let status = get(
        "/v1/status",
        &format!("Authorization: Bearer {}\r\n", token.trim()),
    );
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert!(!status.contains(token.trim()), "the API returned the token");

    // SIGHUP picks up the changed file.
    std::fs::write(resources.join("a.yaml"), site("block")).unwrap();
    signal(&child, "HUP");
    wait_for(&lines, &mut seen, "\"revision\":2");
    assert_eq!(c.get(2, "s").await.action(), Action::Block);

    // An invalid file on SIGHUP is rejected; the old configuration serves.
    std::fs::write(
        resources.join("a.yaml"),
        "kind: Site\nname: default\npolicy: nowhere\n",
    )
    .unwrap();
    signal(&child, "HUP");
    wait_for(&lines, &mut seen, "reload rejected");
    assert_eq!(c.get(3, "s").await.action(), Action::Block);

    // SIGTERM stops cleanly and removes the socket.
    signal(&child, "TERM");
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "shriked did not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    assert!(!socket.exists(), "socket left behind");
    reader.join().unwrap();
    seen.extend(lines.try_iter());

    // Every line is a JSON object with time, level and msg, and no request
    // content leaks into the logs.
    assert!(
        seen.iter().any(|l| l.contains("\"stopped\"")),
        "{}",
        seen.join("\n")
    );
    for l in &seen {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"));
        for key in ["time", "level", "msg"] {
            assert!(v.get(key).is_some(), "{key} missing: {l}");
        }
        assert!(
            !l.contains("SECRET-MARKER"),
            "request content in the log: {l}"
        );
        assert!(!l.contains(token.trim()), "the token in the log: {l}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_arguments_and_bad_config_fail_fast() {
    let out = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--bogus")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("shriked "));

    let dir = testdir();
    let config = dir.join("shriked.yaml");
    std::fs::write(&config, "connector:\n  sockt: /tmp/x.sock\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("shriked.yaml line 2"), "{err}");
    // A config path given explicitly must exist.
    let out = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--config")
        .arg(dir.join("missing.yaml"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}
