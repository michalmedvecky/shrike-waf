//! Runs nginx with the module for one test: a private prefix directory,
//! a generated configuration, and checks of its logs.

use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// The nginx binary and the module under test, from the environment:
/// `SHRIKE_NGINX_BIN` and `SHRIKE_NGINX_MODULE` (absolute paths).
#[derive(Clone, Debug)]
pub struct Env {
    /// nginx binary.
    pub nginx: PathBuf,
    /// `ngx_http_shrike_module.so`.
    pub module: PathBuf,
}

impl Env {
    /// Reads the environment. Panics with instructions if it is not set:
    /// these tests are only built with the `nginx` feature, so a missing
    /// variable is a mistake, not a reason to skip.
    pub fn from_env() -> Self {
        let get = |k: &str| {
            std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| {
                panic!("{k} is not set: run scripts/check nginx, see tests/e2e/README.md")
            })
        };
        Self {
            nginx: get("SHRIKE_NGINX_BIN"),
            module: get("SHRIKE_NGINX_MODULE"),
        }
    }
}

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// A fresh, empty directory for one test under `target/e2e/`.
pub fn test_dir(name: &str) -> PathBuf {
    let base = std::env::var_os("SHRIKE_E2E_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("shrike-e2e"));
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = base.join(format!("{}-{n}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
    dir
}

/// A TCP port that was free a moment ago.
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or_else(|e| panic!("no free port: {e}"))
}

/// What to put into the generated configuration.
#[derive(Clone, Debug, Default)]
pub struct Conf {
    /// Worker processes (default 1).
    pub workers: usize,
    /// `shrike_timeout` (default `200ms`).
    pub timeout: Option<&'static str>,
    /// Extra lines in the `http` block.
    pub http: String,
    /// Extra lines in the `server` block.
    pub server: String,
    /// Lines of the `location /` block; default: `shrike on;` and a
    /// `proxy_pass` to the upstream.
    pub root_location: Option<String>,
}

/// A running nginx.
pub struct Nginx {
    child: Option<Child>,
    /// The prefix directory.
    pub dir: PathBuf,
    /// The port nginx listens on.
    pub port: u16,
    env: Env,
}

/// Writes the configuration and returns its path.
pub fn write_conf(
    env: &Env,
    dir: &Path,
    port: u16,
    socket: &Path,
    upstream: u16,
    c: &Conf,
) -> PathBuf {
    for sub in ["html", "body", "proxy", "fastcgi", "uwsgi", "scgi", "logs"] {
        let _ = fs::create_dir_all(dir.join(sub));
    }
    let workers = c.workers.max(1);
    let root = c.root_location.clone().unwrap_or_else(|| {
        format!("shrike on;\n            proxy_pass http://127.0.0.1:{upstream};")
    });
    let d = dir.display();
    let conf = format!(
        r#"load_module {module};
worker_processes {workers};
daemon off;
master_process on;
pid {d}/nginx.pid;
error_log {d}/error.log info;
events {{
    worker_connections 1024;
}}
http {{
    log_format shrike '$status $shrike_action $shrike_id $shrike_score $shrike_reason $request_uri';
    access_log {d}/access.log shrike;
    client_body_temp_path {d}/body;
    proxy_temp_path {d}/proxy;
    fastcgi_temp_path {d}/fastcgi;
    uwsgi_temp_path {d}/uwsgi;
    scgi_temp_path {d}/scgi;
    shrike_socket unix:{socket};
    shrike_timeout {timeout};
    {http}
    server {{
        listen 127.0.0.1:{port};
        root {d}/html;
        {server}
        location / {{
            {root}
        }}
    }}
}}
"#,
        module = env.module.display(),
        socket = socket.display(),
        http = c.http,
        timeout = c.timeout.unwrap_or("200ms"),
        server = c.server,
    );
    let path = dir.join("nginx.conf");
    fs::write(&path, conf).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
    path
}

impl Nginx {
    /// Starts nginx and waits until it accepts connections.
    pub fn start(env: &Env, dir: &Path, socket: &Path, upstream: u16, c: &Conf) -> Self {
        let port = free_port();
        let conf = write_conf(env, dir, port, socket, upstream, c);
        let stderr =
            fs::File::create(dir.join("stderr.log")).unwrap_or_else(|e| panic!("stderr.log: {e}"));
        let child = Command::new(&env.nginx)
            .arg("-p")
            .arg(dir)
            .arg("-c")
            .arg(&conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|e| panic!("starting {}: {e}", env.nginx.display()));
        let n = Self {
            child: Some(child),
            dir: dir.to_path_buf(),
            port,
            env: env.clone(),
        };
        let mut n = n;
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            let exited = n
                .child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
            assert!(
                Instant::now() < deadline && !exited,
                "nginx did not start listening; stderr:\n{}\nerror log:\n{}",
                fs::read_to_string(dir.join("stderr.log")).unwrap_or_default(),
                n.error_log()
            );
            thread::sleep(Duration::from_millis(20));
        }
        n
    }

    /// Runs `nginx -t` on a configuration and returns (success, output).
    pub fn test_conf(env: &Env, dir: &Path, conf: &Path) -> (bool, String) {
        // `nginx -t` exits without freeing its configuration cycle, by
        // design: LeakSanitizer would report nginx's own allocations. Leaks
        // are still checked in every running nginx (workers free theirs).
        let asan = std::env::var("ASAN_OPTIONS").unwrap_or_default();
        let out = Command::new(&env.nginx)
            .env("ASAN_OPTIONS", format!("{asan}:detect_leaks=0"))
            .arg("-t")
            .arg("-p")
            .arg(dir)
            .arg("-c")
            .arg(conf)
            .output()
            .unwrap_or_else(|e| panic!("running nginx -t: {e}"));
        let text = String::from_utf8_lossy(&out.stderr).into_owned()
            + &String::from_utf8_lossy(&out.stdout);
        (out.status.success(), text)
    }

    fn signal(&self, sig: &str) -> io::Result<()> {
        let Some(child) = &self.child else {
            return Ok(());
        };
        let status = Command::new("kill")
            .arg(format!("-{sig}"))
            .arg(child.id().to_string())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("kill -{sig} failed")))
        }
    }

    /// Reloads the configuration (SIGHUP), like `nginx -s reload`.
    pub fn reload(&self) {
        self.signal("HUP").unwrap_or_else(|e| panic!("reload: {e}"));
    }

    /// Stops gracefully (SIGQUIT) and waits for the master to exit.
    pub fn stop(&mut self) {
        if self.child.is_none() {
            return;
        }
        let _ = self.signal("QUIT");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(c) = self.child.as_mut()
                && let Ok(Some(_)) = c.try_wait()
            {
                self.child = None;
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
            panic!("nginx did not stop within 15 s of SIGQUIT");
        }
    }

    /// The error log.
    pub fn error_log(&self) -> String {
        fs::read_to_string(self.dir.join("error.log")).unwrap_or_default()
    }

    /// The access log lines: `status action id score reason uri`.
    pub fn access_log(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("access.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Waits until the access log has a line for `uri` and returns it
    /// (nginx writes it after the response, so it can lag behind).
    pub fn access_line(&self, uri: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(l) = self
                .access_log()
                .into_iter()
                .find(|l| l.ends_with(&format!(" {uri}")))
            {
                return l;
            }
            assert!(Instant::now() < deadline, "no access log line for {uri}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stops nginx and fails the test on a crash, a sanitizer report or an
    /// alert in its logs.
    pub fn finish(mut self) {
        self.stop();
        self.check_logs();
    }

    fn check_logs(&self) {
        let stderr = fs::read_to_string(self.dir.join("stderr.log")).unwrap_or_default();
        let log = self.error_log();
        for text in [&stderr, &log] {
            for bad in [
                "AddressSanitizer",
                "LeakSanitizer",
                "runtime error:",
                "[alert]",
                "[emerg]",
                "exited on signal",
            ] {
                assert!(
                    !text.contains(bad),
                    "nginx logged \"{bad}\" ({}):\n{text}",
                    self.env.nginx.display()
                );
            }
        }
    }
}

impl Drop for Nginx {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
