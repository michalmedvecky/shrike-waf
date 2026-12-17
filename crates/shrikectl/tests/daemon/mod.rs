//! A real `shriked` in-process for the `shrikectl` tests (the `noop`
//! engine, the admin API on an ephemeral loopback port, files under
//! `/tmp`), and `shrikectl` run in-process against it. The same harness
//! as `tests/status.rs`, with resource files.

#![allow(dead_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use shriked::resource::Resource;
use shriked::{Daemon, DaemonConfig, NoEvents, Options, Registry, api};

pub const DEFAULTS: [&str; 3] = [
    "kind: EngineConfig\nname: e\nengine: noop\nspec: {verdict: allow}\n",
    "kind: Policy\nname: default\nengines:\n  - {config: e, mode: detect}\n",
    "kind: Site\nname: default\npolicy: default\n",
];

/// Operator free text that the redacted view must never show.
pub const CANARY: &str = "canary-7f3e";

pub struct Shriked {
    rt: tokio::runtime::Runtime,
    daemon: Option<Daemon>,
    server: Option<shrike_api::Server>,
    pub dir: PathBuf,
    pub endpoint: String,
    pub token_file: PathBuf,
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
    pub fn start() -> Shriked {
        Self::start_with(&[])
    }

    /// Starts with `files` (name, YAML) in `resources_dir`: file-origin
    /// resources.
    pub fn start_with(files: &[(&str, &str)]) -> Shriked {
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
        for (name, text) in files {
            std::fs::write(config.resources_dir.join(name), text).unwrap();
        }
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
    pub fn config_file(&self) -> PathBuf {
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

    pub fn token(&self) -> String {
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

pub struct Run {
    pub code: i32,
    pub out: String,
    pub err: String,
}

/// Runs `shrikectl` in-process with `env` as its whole environment and
/// `config` as its `shriked.yaml`.
pub fn run(args: &str, env: &[(&str, &str)], config: PathBuf) -> Run {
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
