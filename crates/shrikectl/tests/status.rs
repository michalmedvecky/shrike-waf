//! `shrikectl status` against a real daemon (in-process `shriked` with the
//! `noop` engine and the admin API on an ephemeral loopback port), in all
//! three output modes, plus the built binary's exit codes.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use shriked::resource::Resource;
use shriked::{Daemon, DaemonConfig, NoEvents, Options, Registry, api};

const DEFAULTS: [&str; 3] = [
    "kind: EngineConfig\nname: e\nengine: noop\nspec: {verdict: allow}\n",
    "kind: Policy\nname: default\nengines:\n  - {config: e, mode: detect}\n",
    "kind: Site\nname: default\npolicy: default\n",
];

/// Operator free text that the redacted view must never show.
const CANARY: &str = "canary-7f3e";

struct Shriked {
    rt: tokio::runtime::Runtime,
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
    dir: PathBuf,
    endpoint: String,
    token_file: PathBuf,
}

fn testdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = PathBuf::from("/tmp").join(format!(
        "shrikectl-{}-{}",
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
        config.instance.labels.insert("env".into(), CANARY.into());
        config.api.listen = "127.0.0.1:0".parse().unwrap();
        config.api.token_file = dir.join("api-token");
        std::fs::create_dir_all(&config.resources_dir).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let options = Options {
            registry: Registry::builtin(),
            defaults: DEFAULTS
                .iter()
                .map(|t| Resource::from_yaml(t, 1).unwrap())
                .collect(),
            sink: std::sync::Arc::new(NoEvents),
            ..Options::default()
        };
        let (daemon, server) = rt.block_on(async {
            let daemon = Daemon::start(&config, options).await.unwrap();
            let server = api::start_with(&config, &daemon, None, dir.join("builtin"))
                .await
                .unwrap();
            (daemon, server)
        });
        let endpoint = format!("http://{}", server.local_addr());
        Shriked {
            rt,
            daemon: Some(daemon),
            server: Some(server),
            token_file: config.api.token_file.clone(),
            dir,
            endpoint,
        }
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

    fn token(&self) -> String {
        std::fs::read_to_string(&self.token_file)
            .unwrap()
            .trim()
            .to_owned()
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
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

/// Runs `shrikectl` in-process with `env` as its whole environment and
/// `config` as its `shriked.yaml`.
fn run(args: &str, env: &[(&str, &str)], config: PathBuf) -> Run {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let host = shrikectl::Host {
        env: Box::new(move |name| env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())),
        config_path: config,
    };
    let args = std::iter::once("shrikectl")
        .chain(args.split_whitespace())
        .map(OsString::from);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = shrikectl::run(args, &host, &mut out, &mut err);
    Run {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

#[test]
fn status_in_all_three_modes() {
    let d = Shriked::start();
    let token = d.token();
    let env = [
        ("SHRIKE_ENDPOINT", d.endpoint.as_str()),
        ("SHRIKE_TOKEN", token.as_str()),
    ];
    let nowhere = d.dir.join("absent.yaml");

    let human = run("status", &env, nowhere.clone());
    assert_eq!(human.code, 0, "{}", human.err);
    let first = human.out.lines().next().unwrap();
    assert!(first.starts_with("shriked "), "{}", human.out);
    assert!(first.contains(" on test, up "), "{}", human.out);
    assert!(
        human.out.contains("engines      e (noop): ready"),
        "{}",
        human.out
    );

    let json = run("status --output json", &env, nowhere);
    assert_eq!(json.code, 0, "{}", json.err);
    let full: Value = serde_json::from_str(&json.out).unwrap();
    assert_eq!(full["instance"]["labels"]["env"], CANARY);
    assert!(full.get("redacted").is_none());

    // Redacted: no flags, no environment; the daemon's file is read.
    let redacted = run("--output redacted status", &[], d.config_file());
    assert_eq!(redacted.code, 0, "{}", redacted.err);
    let r: Value = serde_json::from_str(&redacted.out).unwrap();
    assert_eq!(r["redacted"], true);
    assert_eq!(r["revision"], full["revision"]);
    assert_eq!(r["engines"][0]["state"], "ready");
    assert!(!redacted.out.contains(CANARY), "{}", redacted.out);
}

#[test]
fn redacted_ignores_the_environment() {
    let d = Shriked::start();
    // The environment points at nothing; the file at the daemon.
    let env = [
        ("SHRIKE_ENDPOINT", "http://127.0.0.1:1"),
        ("SHRIKE_TOKEN", "wrong"),
    ];
    let r = run("status --output redacted", &env, d.config_file());
    assert_eq!(r.code, 0, "{}", r.err);
}

#[test]
fn a_wrong_token_is_exit_1_with_the_table_message() {
    let d = Shriked::start();
    let env = [
        ("SHRIKE_ENDPOINT", d.endpoint.as_str()),
        ("SHRIKE_TOKEN", "wrong"),
    ];
    let r = run("status", &env, d.dir.join("absent.yaml"));
    assert_eq!(r.code, 1);
    assert_eq!(
        r.err,
        "error: the API token was rejected (SHRIKE_TOKEN); check its value\n"
    );
    let r = run("status --output json", &env, d.dir.join("absent.yaml"));
    assert_eq!(r.code, 1);
    assert!(r.out.is_empty());
    let p: Value = serde_json::from_str(&r.err).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:unauthorized");
    assert_eq!(p["status"], 401);
}

#[test]
fn engines_list() {
    let d = Shriked::start();
    let r = run("engines list --output redacted", &[], d.config_file());
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "noop")
    );
    let r = run("engines list", &[], d.config_file());
    assert!(r.out.starts_with("KIND"), "{}", r.out);
}

fn binary(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_shrikectl"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn binary_exit_codes() {
    let d = Shriked::start();
    let token = d.token();
    let ok = binary(
        &["status"],
        &[("SHRIKE_ENDPOINT", &d.endpoint), ("SHRIKE_TOKEN", &token)],
    );
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");

    // No control_plane block: nothing to wait for, exit 1 at once.
    let env = [("SHRIKE_ENDPOINT", &*d.endpoint), ("SHRIKE_TOKEN", &*token)];
    let no_link = binary(&["--output", "json", "status", "--wait", "60s"], &env);
    assert_eq!(no_link.status.code(), Some(1), "{no_link:?}");
    let p: Value = serde_json::from_slice(&no_link.stderr).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:not-connected");
    let bad = binary(&["status", "--wait", "1d"], &env);
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");

    let unreachable = binary(
        &["--output", "json", "status"],
        &[
            ("SHRIKE_ENDPOINT", "http://127.0.0.1:1"),
            ("SHRIKE_TOKEN", "t"),
        ],
    );
    assert_eq!(unreachable.status.code(), Some(1));
    let p: Value = serde_json::from_slice(&unreachable.stderr).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:daemon-unreachable");
    assert!(
        p["detail"]
            .as_str()
            .unwrap()
            .starts_with("cannot reach shriked at http://127.0.0.1:1: ")
    );

    for args in [
        &["--output", "redacted", "--output", "json", "status"][..],
        &["--output", "redacted", "status", "--output=redacted"],
        &["--output", "redacted", "--endpoint", "http://x", "status"],
        &[
            "--output",
            "redacted",
            "--token-file",
            "/etc/shadow",
            "status",
        ],
        &["--token", "t", "status"],
        &["frobnicate"],
    ] {
        let o = binary(args, &[]);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {o:?}");
    }
    // A usage error in redacted mode is a problem object too.
    let o = binary(
        &["--output", "redacted", "--endpoint", "http://x", "status"],
        &[],
    );
    let p: Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(p["type"], "urn:shrike:problem:usage-error");

    let help = binary(&["--help"], &[]);
    assert_eq!(help.status.code(), Some(0));
}
