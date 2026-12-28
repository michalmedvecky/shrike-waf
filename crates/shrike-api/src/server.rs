//! The listener: HTTP/1.1 connections served by hyper, bounded in number
//! and in the time a client may take to send its headers.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::artifacts::Artifacts;
use crate::auth::RateLimit;
use crate::backend::Backend;
use crate::handlers;
use crate::metrics::Registry;

/// API connections served at once; more wait in the kernel's accept queue.
/// The API is for operators and tools, not traffic.
const MAX_CONNECTIONS: usize = 64;
/// A client must send its request headers within this time.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// The read buffer, which bounds the request line and headers.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// How requests authenticate (`api.auth`).
#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    /// `Authorization: Bearer <token>` with this token.
    Token(String),
    /// No authentication (`api.auth: none`).
    None,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the token.
        match self {
            Auth::Token(_) => f.write_str("Token(..)"),
            Auth::None => f.write_str("None"),
        }
    }
}

/// What the server is configured with (the `api` section of
/// `shriked.yaml`, contract C4, plus the artifact directories).
#[derive(Debug, Clone)]
pub struct Config {
    /// `api.listen`. Port 0 picks a free port (tests).
    pub listen: SocketAddr,
    /// `api.auth` with the token read from `api.token_file`.
    pub auth: Auth,
    /// `api.metrics_public`.
    pub metrics_public: bool,
    /// Uploaded artifacts: `state_dir/artifacts`.
    pub artifacts_dir: PathBuf,
    /// Packaged artifacts: `/usr/share/shrike/artifacts`.
    pub builtin_artifacts_dir: PathBuf,
}

/// What every request handler shares.
pub(crate) struct State {
    pub addr: SocketAddr,
    pub auth: Auth,
    pub metrics_public: bool,
    pub backend: Arc<dyn Backend>,
    pub registry: Arc<Registry>,
    pub artifacts: Arc<Artifacts>,
    pub limiter: RateLimit,
    /// Serialises artifact uploads and deletes. Configuration writes need
    /// no lock here: the backend checks their preconditions under its own.
    pub writes: tokio::sync::Mutex<()>,
}

/// A running API server.
#[derive(Debug)]
pub struct Server {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Server {
    /// The address it listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops listening and closes every connection.
    pub async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

/// Binds `config.listen` and serves the API until [`Server::stop`].
pub async fn serve(
    config: Config,
    backend: Arc<dyn Backend>,
    registry: Arc<Registry>,
) -> Result<Server, String> {
    let artifacts = {
        let (up, builtin) = (
            config.artifacts_dir.clone(),
            config.builtin_artifacts_dir.clone(),
        );
        // Temporary files left by a crash are removed by the daemon at
        // start, before anything can write new ones (`Artifacts::clean_temp`).
        tokio::task::spawn_blocking(move || Artifacts::open(&up, &builtin))
            .await
            .map_err(|e| format!("opening the artifact store failed: {e}"))??
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("cannot listen on api.listen {}: {e}", config.listen))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("cannot read the address of api.listen: {e}"))?;
    let state = Arc::new(State {
        addr,
        auth: config.auth,
        metrics_public: config.metrics_public,
        backend,
        registry,
        artifacts: Arc::new(artifacts),
        limiter: RateLimit::new(),
        writes: tokio::sync::Mutex::new(()),
    });
    let (shutdown, rx) = watch::channel(false);
    let task = tokio::spawn(accept_loop(listener, state, rx));
    tracing::info!(listen = %addr, "admin API listening");
    Ok(Server {
        addr,
        shutdown,
        task,
    })
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<State>,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut conns = JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        let permit = tokio::select! {
            p = Arc::clone(&slots).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = shutdown.changed() => break,
        };
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "accepting an API connection failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = shutdown.changed() => break,
        };
        let _ = stream.set_nodelay(true);
        let state = Arc::clone(&state);
        conns.spawn(async move {
            let svc = service_fn(move |req| {
                let state = Arc::clone(&state);
                async move { Ok::<_, Infallible>(handlers::handle(state, req, peer).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(MAX_HEADER_BYTES)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
            drop(permit);
        });
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}
