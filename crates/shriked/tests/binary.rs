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
    // The event store's series (C8), with redaction on.
    let metrics = get(
        "/metrics",
        &format!("Authorization: Bearer {}\r\n", token.trim()),
    );
    assert!(
        metrics.contains("\nshrike_events_written_total "),
        "{metrics}"
    );
    assert!(
        metrics.contains("\nshrike_events_dropped_total{reason=\"queue_full\"} 0"),
        "{metrics}"
    );
    assert!(
        metrics.contains("\nshrike_events_redaction_disabled 0"),
        "{metrics}"
    );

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
    assert!(
        !seen.iter().any(|l| l.contains(REDACTION_NONE)),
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

const REDACTION_NONE: &str = "events.redaction is none";

/// `events.redaction: none` (C7 product owner decision 5): an error line at
/// start and at every reload (SIGHUP and the API), and the gauge reads 1.
#[tokio::test(flavor = "multi_thread")]
async fn redaction_none_is_logged_at_every_start_and_reload() {
    let dir = testdir();
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let config = dir.join("shriked.yaml");
    std::fs::write(
        &config,
        format!(
            "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  listen: 127.0.0.1:0\n  auth: none\nevents:\n  redaction: none\n",
            dir.join("s.sock").display(),
            resources.display(),
            dir.join("state").display(),
        ),
    )
    .unwrap();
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
    let listen = seen
        .iter()
        .find(|l| l.contains("admin API listening"))
        .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["listen"].as_str().map(str::to_owned))
        .unwrap();
    let request = |line: &str| {
        let mut s = std::net::TcpStream::connect(&listen).unwrap();
        write!(
            s,
            "{line} HTTP/1.1\r\nHost: {listen}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let metrics = request("GET /metrics");
    assert!(
        metrics.contains("\nshrike_events_redaction_disabled 1"),
        "{metrics}"
    );
    let count = |seen: &[String]| {
        seen.iter()
            .filter(|l| l.contains(REDACTION_NONE) && l.contains("\"level\":\"error\""))
            .count()
    };
    assert_eq!(count(&seen), 1, "{}", seen.join("\n"));

    signal(&child, "HUP");
    wait_for(&lines, &mut seen, "resources reloaded");
    assert_eq!(count(&seen), 2, "{}", seen.join("\n"));
    let reload = request("POST /v1/reload");
    assert!(reload.starts_with("HTTP/1.1 200"), "{reload}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while count(&seen) < 3 {
        assert!(Instant::now() < deadline, "{}", seen.join("\n"));
        if let Ok(l) = lines.recv_timeout(Duration::from_millis(100)) {
            seen.push(l);
        }
    }

    signal(&child, "TERM");
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    seen.extend(lines.try_iter());
    assert_eq!(count(&seen), 3, "{}", seen.join("\n"));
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

/// `shriked --check` (#60 T5-3): exit 0 with a summary on stdout, or exit 1
/// with one error per line on stderr. It binds no socket and creates no
/// state directory.
#[test]
fn check_validates_without_starting() {
    let dir = testdir();
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let socket = dir.join("s.sock");
    let state = dir.join("state");
    let config = dir.join("shriked.yaml");
    let token_file = dir.join("api-token");
    let config_text = format!(
        "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  token_file: {}\n",
        socket.display(),
        resources.display(),
        state.display(),
        token_file.display(),
    );
    std::fs::write(&config, &config_text).unwrap();
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_shriked"))
            .arg("--check")
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap()
    };
    std::fs::write(
        resources.join("a.yaml"),
        noop_yaml("e", "{verdict: block}") + &policy_yaml("  - {config: e, mode: block}\n", ""),
    )
    .unwrap();
    let out = check();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.starts_with("shriked: configuration ok"), "{stdout}");
    assert!(!socket.exists(), "check bound the socket");
    assert!(!state.exists(), "check created the state directory");
    // This build cannot build the built-in defaults (no model bundle): with
    // a Site `default` in the files that is not worth a warning, without
    // one it is.
    assert!(out.stderr.is_empty(), "{out:?}");
    std::fs::write(
        resources.join("a.yaml"),
        noop_yaml("e", "{verdict: block}")
            + "kind: Policy\nname: p\nengines:\n  - {config: e, mode: block}\n---\nkind: Site\nname: shop\npolicy: p\n",
    )
    .unwrap();
    let out = check();
    assert!(out.status.success(), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("shriked: warning: default resources left out: "),
        "{err}"
    );
    assert!(!state.exists(), "check created the state directory");

    // An engine spec the engine refuses, and a typo in a mode.
    std::fs::write(
        resources.join("a.yaml"),
        noop_yaml("e", "{verdict: bogus}") + &policy_yaml("  - {config: e, mode: blok}\n", ""),
    )
    .unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(
            "/engines/0/mode: \"blok\" is not one of: off, detect, block (did you mean block?)"
        ),
        "{err}"
    );
    assert!(
        err.ends_with("shriked: configuration invalid: 1 error\n"),
        "{err}"
    );
    std::fs::write(
        resources.join("a.yaml"),
        noop_yaml("e", "{verdict: bogus}") + &policy_yaml("  - {config: e, mode: block}\n", ""),
    )
    .unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("EngineConfig \"e\" /spec/verdict"), "{err}");
    std::fs::write(
        resources.join("a.yaml"),
        noop_yaml("e", "{verdict: block}") + &policy_yaml("  - {config: e, mode: block}\n", ""),
    )
    .unwrap();

    // A token file the admin API would refuse at start: an error here too,
    // and the check does not create a missing one.
    std::fs::write(&token_file, "\n").unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot read api.token_file"), "{err}");
    std::fs::remove_file(&token_file).unwrap();
    assert!(check().status.success());
    assert!(!token_file.exists(), "check created the token file");

    // A start-up rule of the admin API: TLS is not in this build.
    std::fs::write(
        &config,
        config_text.clone() + "  tls: {cert_file: /c, key_file: /k}\n",
    )
    .unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("api.tls: is not supported in this build"),
        "{err}"
    );

    // An invalid shriked.yaml fails the same way.
    std::fs::write(&config, "api:\n  listn: x\n").unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("line 2: api.listn: unknown key (did you mean api.listen?)"),
        "{err}"
    );
    assert!(!socket.exists() && !state.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `shriked --check` without a `control_plane` block over a revision with
/// delivered resources (C10 "Detach"): still ok, with a warning on stderr
/// that names how many a start adopts. Without delivered resources, none.
#[test]
fn check_warns_that_a_start_detaches() {
    use shriked::resource::CpSource;
    use shriked::{ConfigManager, Registry, Resource};

    let dir = testdir();
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let state = dir.join("state");
    let config = dir.join("shriked.yaml");
    std::fs::write(
        &config,
        format!(
            "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  auth: none\n",
            dir.join("s.sock").display(),
            resources.display(),
            state.display(),
        ),
    )
    .unwrap();
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_shriked"))
            .arg("--check")
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap()
    };
    let warning = "no control_plane block: a start adopts the";
    let m = ConfigManager::open(&state, &resources, Registry::builtin(), Vec::new()).unwrap();
    let out = check();
    assert!(out.status.success(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains(warning));

    let cp = CpSource {
        url: "https://cp.example".into(),
        config_set: "prod".into(),
    };
    let bundle = [
        serde_json::json!({"kind": "EngineConfig", "name": "e", "engine": "noop", "spec": {"verdict": "block"}}),
        serde_json::json!({"kind": "Policy", "name": "p", "engines": [{"config": "e", "mode": "block"}]}),
        serde_json::json!({"kind": "Site", "name": "shop", "policy": "p"}),
    ]
    .into_iter()
    .map(|v| (Resource::from_json(v).unwrap(), cp.clone()))
    .collect();
    m.deliver(bundle, |_| Ok(())).unwrap();
    drop(m);
    let out = check();
    assert!(out.status.success(), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.lines().any(|l| l.starts_with("shriked: warning: ")
            && l.contains(
                "a start adopts the 3 delivered resources as API resources (revision cause detach)"
            )),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a rejected reload the systemd status names the first error, and
/// a successful reload clears it (#60 T5-1), whether `SIGHUP` or
/// `POST /v1/reload` asked for it (#172). The test plays systemd's
/// notification socket.
#[test]
fn rejected_reload_shows_in_the_systemd_status() {
    use std::os::unix::net::UnixDatagram;
    let dir = testdir();
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let config = dir.join("shriked.yaml");
    std::fs::write(
        &config,
        format!(
            "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  listen: 127.0.0.1:0\n  auth: none\n",
            dir.join("s.sock").display(),
            resources.display(),
            dir.join("state").display(),
        ),
    )
    .unwrap();
    let good =
        noop_yaml("e", "{verdict: allow}") + &policy_yaml("  - {config: e, mode: block}\n", "");
    let bad = "kind: Site\nname: default\npolicy: nowhere\n";
    std::fs::write(resources.join("a.yaml"), &good).unwrap();
    let notify_path = dir.join("notify.sock");
    let systemd = UnixDatagram::bind(&notify_path).unwrap();
    systemd
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_shriked"))
        .arg("--config")
        .arg(&config)
        .env("NOTIFY_SOCKET", &notify_path)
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
    let recv = || {
        let mut buf = [0u8; 4096];
        let n = systemd
            .recv(&mut buf)
            .expect("no notification from shriked");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    };
    assert_eq!(recv(), "READY=1");
    let mut seen = Vec::new();
    wait_for(&lines, &mut seen, "shriked started");
    let listen = seen
        .iter()
        .find(|l| l.contains("admin API listening"))
        .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["listen"].as_str().map(str::to_owned))
        .unwrap();
    let reload = || {
        let mut s = std::net::TcpStream::connect(&listen).unwrap();
        write!(
            s,
            "POST /v1/reload HTTP/1.1\r\nHost: {listen}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let rejected = format!(
        "STATUS=reload rejected: {} line 1: Site \"default\" /policy: Policy \"nowhere\" does not exist",
        resources.join("a.yaml").display()
    );

    // SIGHUP: rejected, then cleared.
    std::fs::write(resources.join("a.yaml"), bad).unwrap();
    signal(&child, "HUP");
    assert_eq!(recv(), "RELOADING=1");
    assert_eq!(recv(), rejected);
    assert_eq!(recv(), "READY=1");
    std::fs::write(resources.join("a.yaml"), &good).unwrap();
    signal(&child, "HUP");
    assert_eq!(recv(), "RELOADING=1");
    assert_eq!(recv(), "STATUS=");
    assert_eq!(recv(), "READY=1");

    // Rejected by SIGHUP, fixed through the API: the status is cleared.
    std::fs::write(resources.join("a.yaml"), bad).unwrap();
    signal(&child, "HUP");
    assert_eq!(recv(), "RELOADING=1");
    assert_eq!(recv(), rejected);
    assert_eq!(recv(), "READY=1");
    std::fs::write(resources.join("a.yaml"), &good).unwrap();
    let r = reload();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(recv(), "STATUS=");

    // Rejected through the API: the status says so.
    std::fs::write(resources.join("a.yaml"), bad).unwrap();
    let r = reload();
    assert!(r.starts_with("HTTP/1.1 422"), "{r}");
    assert_eq!(recv(), rejected);

    signal(&child, "TERM");
    assert_eq!(recv(), "STOPPING=1");
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Requests for a site name without a Site are visible (#63 M3): the start
/// line counts the Sites, a missing Site `default` is a warning, an
/// unknown name is warned about once a minute and gets the verdict reason
/// `unknown_site`, and a fallback to `default` is logged once per name.
/// This build cannot build the built-in defaults (no model bundle), which
/// is said at start too.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_site_names_are_logged() {
    let dir = testdir();
    let socket = dir.join("s.sock");
    let resources = dir.join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    let config = dir.join("shriked.yaml");
    std::fs::write(
        &config,
        format!(
            "connector:\n  socket: {}\nresources_dir: {}\nstate_dir: {}\napi:\n  listen: 127.0.0.1:0\n  auth: none\n",
            socket.display(),
            resources.display(),
            dir.join("state").display(),
        ),
    )
    .unwrap();
    let shop = noop_yaml("e", "{}")
        + "kind: Policy\nname: p\nengines:\n  - {config: e, mode: detect}\n---\nkind: Site\nname: shop\npolicy: p\n";
    std::fs::write(resources.join("a.yaml"), &shop).unwrap();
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
    let started = seen.iter().find(|l| l.contains("shriked started")).unwrap();
    assert!(started.contains("\"sites\":1"), "{started}");
    let warns = |seen: &[String], needle: &str| {
        seen.iter()
            .filter(|l| l.contains(needle) && l.contains("\"level\":\"warn\""))
            .count()
    };
    assert_eq!(warns(&seen, "cannot be built in this daemon"), 1);
    assert_eq!(warns(&seen, "no Site \\\"default\\\""), 1);
    wait_socket(&socket);

    let mut c = Connector::connect(&socket).await;
    assert!(matches!(c.hello(1).await, In::HelloAck { version: 1, .. }));
    for stream in 1..=2 {
        let v = c.get(stream, "shpo").await;
        assert!(
            matches!(&v, In::Verdict { action: Action::Allow, reason, .. } if reason == "unknown_site"),
            "{v:?}"
        );
    }
    wait_for(&lines, &mut seen, "\"site\":\"shpo\"");

    // With a Site `default`, the unknown name falls back to it, logged once.
    let shop = shop + "---\nkind: Site\nname: default\npolicy: p\n";
    std::fs::write(resources.join("a.yaml"), &shop).unwrap();
    signal(&child, "HUP");
    wait_for(&lines, &mut seen, "\"sites\":2");
    for stream in 3..=4 {
        let v = c.get(stream, "shpo").await;
        assert!(
            matches!(&v, In::Verdict { reason, .. } if reason.is_empty()),
            "{v:?}"
        );
    }
    wait_for(&lines, &mut seen, "using Site");

    // A new configuration starts over: the name is logged once more.
    std::fs::write(
        resources.join("a.yaml"),
        shop + "---\nkind: Site\nname: blog\npolicy: p\n",
    )
    .unwrap();
    signal(&child, "HUP");
    wait_for(&lines, &mut seen, "\"sites\":3");
    let v = c.get(5, "shpo").await;
    assert!(matches!(&v, In::Verdict { .. }), "{v:?}");
    let using = |seen: &[String]| seen.iter().filter(|l| l.contains("using Site")).count();
    while using(&seen) < 2 {
        let l = lines
            .recv_timeout(Duration::from_secs(20))
            .expect("the fallback is logged again after a reload");
        seen.push(l);
    }

    signal(&child, "TERM");
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    seen.extend(lines.try_iter());
    let shpo = |level: &str| {
        seen.iter()
            .filter(|l| l.contains("\"site\":\"shpo\"") && l.contains(level))
            .count()
    };
    assert_eq!(shpo("\"level\":\"warn\""), 1, "{}", seen.join("\n"));
    assert_eq!(shpo("\"level\":\"info\""), 2, "{}", seen.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}
