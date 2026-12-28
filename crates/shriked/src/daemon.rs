//! Starting and stopping the daemon: listeners, the configuration, the
//! connection tasks (spec 5.1, 6.1).

use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::DaemonConfig;
use crate::conn::{self, Limits, Shared};
use crate::connections::Connections;
use crate::id::IdGen;
use crate::link::{Link, Sources};
use crate::manager::{ConfigManager, WriteError, WriteResult};
use crate::registry::Registry;
use crate::report::{NoEvents, Observers, ReportSink};
use crate::resource::{self, Resource};
use crate::state_fs;
use crate::stats::Stats;

/// What the daemon is built with besides `shriked.yaml`. The binary uses
/// the defaults; tests and later work packages replace parts.
pub struct Options {
    /// The engine kinds.
    pub registry: Registry,
    /// The resources seeded on first start (issue #46).
    pub defaults: Vec<Resource>,
    /// Where finished transactions go (the event store, W7).
    pub sink: Arc<dyn ReportSink>,
    /// Protocol timeouts and limits.
    pub limits: Limits,
    /// The control plane link's time limits (C10 "Limits"; tests shorten
    /// them).
    pub link: crate::link::Timings,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            registry: Registry::builtin(),
            defaults: resource::defaults(),
            sink: Arc::new(NoEvents),
            limits: Limits::default(),
            link: crate::link::Timings::default(),
        }
    }
}

/// A running daemon.
pub struct Daemon {
    manager: Arc<ConfigManager>,
    stats: Arc<Stats>,
    connections: Arc<Connections>,
    started_at: SystemTime,
    shutdown: watch::Sender<bool>,
    shared: Arc<Shared>,
    accept: Vec<JoinHandle<()>>,
    socket: PathBuf,
    tcp_listen: Option<std::net::SocketAddr>,
    link: Option<Link>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

impl Daemon {
    /// Activates the configuration and starts listening: [`Daemon::open`]
    /// then [`Daemon::listen`]. Must run on a multi-threaded tokio runtime
    /// with time and I/O enabled.
    pub async fn start(config: &DaemonConfig, options: Options) -> Result<Daemon, String> {
        let mut daemon = Daemon::open(config, options).await?;
        daemon.listen().await?;
        Ok(daemon)
    }

    /// Activates the configuration without listening for connectors yet,
    /// so the admin API can start first (start order: configuration, event
    /// store, API, connectors). [`Daemon::listen`] opens the listeners.
    pub async fn open(config: &DaemonConfig, options: Options) -> Result<Daemon, String> {
        let started_at = SystemTime::now();
        state_fs::create_dir(&config.state_dir)?;
        let state_dir = config.state_dir.clone();
        let resources_dir = config.resources_dir.clone();
        let detached = config.control_plane.is_none();
        let Options {
            registry,
            defaults,
            sink,
            limits,
            link: link_timings,
        } = options;
        // Engine instances register their series in the registry the
        // metrics endpoint reads (W6).
        let stats = Arc::new(Stats::new(Arc::new(shrike_api::metrics::Registry::new())));
        let registry = registry.with_stats(Arc::clone(&stats));
        let manager = tokio::task::spawn_blocking(move || {
            // Engines read model bundles from the same directories the
            // admin API uploads to and lists (spec 6.6).
            let store = shrike_api::artifacts::Artifacts::open(
                &state_dir.join("artifacts"),
                std::path::Path::new(crate::api::BUILTIN_ARTIFACTS_DIR),
            )?;
            // Temporary files an upload or a delivery fetch left: once, at
            // start, before the admin API and the link can start new ones
            // (C10 rule 1: no fetch resumes across restarts).
            store.clean_temp();
            let registry = if registry.has_artifacts() {
                registry
            } else {
                registry.with_artifacts(Arc::new(store))
            };
            let manager = ConfigManager::open(&state_dir, &resources_dir, registry, defaults)?;
            if detached {
                detach(&manager, &state_dir)?;
            }
            Ok::<_, String>(manager)
        })
        .await
        .map_err(|e| format!("loading the configuration failed: {e}"))??;
        let manager = Arc::new(manager);

        let observers = Observers::start(Arc::clone(&stats))
            .map_err(|e| format!("cannot start the observe thread: {e}"))?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(Shared {
            active: manager.active(),
            stats: Arc::clone(&stats),
            sink,
            observers,
            ids: IdGen::new(),
            limits,
            instance: config.instance.name.clone(),
            max_streams: config.connector.max_streams_per_connection,
            shutdown: shutdown_rx,
            connections: Arc::new(Connections::default()),
        });
        // The control plane link (C10), on its own thread, never in the
        // request path. It reads the revision and the status as the admin
        // API does.
        let link = match &config.control_plane {
            None => None,
            Some(cp) => {
                let (m, m2) = (Arc::clone(&manager), Arc::clone(&manager));
                let connections = Arc::clone(&shared.connections);
                let instance = config.instance.clone();
                let artifacts_dir = config.state_dir.join("artifacts");
                let artifacts = Arc::new(shrike_api::artifacts::Artifacts::open(
                    &artifacts_dir,
                    Path::new(crate::api::BUILTIN_ARTIFACTS_DIR),
                )?);
                let sources = Sources {
                    revision: Box::new(move || m.revision()),
                    status: Box::new(move || {
                        crate::api::status_json(&m2, &connections, &instance, started_at)
                    }),
                    manager: Arc::clone(&manager),
                    artifacts,
                    artifacts_dir,
                };
                Some(Link::start(
                    cp,
                    &config.state_dir,
                    &config.instance,
                    sources,
                    link_timings,
                )?)
            }
        };
        Ok(Daemon {
            manager,
            stats,
            connections: Arc::clone(&shared.connections),
            started_at,
            shutdown,
            shared,
            accept: Vec::new(),
            socket: config.connector.socket.clone(),
            tcp_listen: config.connector.tcp_listen,
            link,
        })
    }

    /// `shriked --check`: validates the resources and builds the engines
    /// the way [`open`](Self::open) would, reading the same artifact
    /// directories, but creates, writes and binds nothing. Also reads an
    /// existing `api.token_file`, which the admin API refuses at start
    /// when it is empty or unreadable. Returns the number of resources, or
    /// one line per error.
    pub fn check(config: &DaemonConfig, options: Options) -> Result<usize, Vec<String>> {
        let token = match config.api.auth {
            crate::config::ApiAuth::Token => {
                shrike_api::check_token_file(&config.api.token_file).err()
            }
            crate::config::ApiAuth::None => None,
        };
        let registry = if options.registry.has_artifacts() {
            options.registry
        } else {
            let store = shrike_api::artifacts::Artifacts::read_only(
                &config.state_dir.join("artifacts"),
                std::path::Path::new(crate::api::BUILTIN_ARTIFACTS_DIR),
            );
            options.registry.with_artifacts(Arc::new(store))
        };
        let result = ConfigManager::check(
            &config.state_dir,
            &config.resources_dir,
            registry,
            options.defaults,
        );
        if config.control_plane.is_none()
            && let Ok(n @ 1..) = ConfigManager::delivered_at_start(&config.state_dir)
        {
            eprintln!(
                "shriked: warning: no control_plane block: a start adopts the {n} delivered resources as API resources (revision cause detach) and deletes {}",
                crate::link::delivery_file(&config.state_dir).display()
            );
        }
        match (result, token) {
            (result, None) => result,
            (Ok(_), Some(e)) => Err(vec![e]),
            (Err(mut errors), Some(e)) => {
                errors.insert(0, e);
                Err(errors)
            }
        }
    }

    /// Opens the connector listeners and starts accepting connections.
    /// Calling it again does nothing.
    pub async fn listen(&mut self) -> Result<(), String> {
        if !self.accept.is_empty() {
            return Ok(());
        }
        let mut listeners = vec![("unix", Listener::Unix(bind_unix(&self.socket)?))];
        if let Some(addr) = self.tcp_listen {
            let l = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    let _ = std::fs::remove_file(&self.socket);
                    return Err(format!("cannot listen on connector.tcp_listen {addr}: {e}"));
                }
            };
            listeners.push(("tcp", Listener::Tcp(l)));
        }
        let slots = Arc::new(Semaphore::new(self.shared.limits.max_connections));
        self.accept = listeners
            .into_iter()
            .map(|(name, l)| {
                tokio::spawn(accept_loop(
                    l,
                    name,
                    Arc::clone(&self.shared),
                    Arc::clone(&slots),
                ))
            })
            .collect();
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            instance = self.shared.instance.as_str(),
            socket = %self.socket.display(),
            revision = self.manager.revision(),
            sites = self.manager.sites(),
            engines = self.manager.registry().kinds().collect::<Vec<_>>().join(","),
            "shriked started"
        );
        Ok(())
    }

    /// The configuration manager (the seam for the local API, W6).
    pub fn manager(&self) -> &Arc<ConfigManager> {
        &self.manager
    }

    /// The counters.
    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }

    /// The connected connectors.
    pub fn connections(&self) -> &Arc<Connections> {
        &self.connections
    }

    /// The control plane link's state, with a `control_plane` block.
    pub fn link(&self) -> Option<&Arc<crate::link::Shared>> {
        self.link.as_ref().map(Link::shared)
    }

    /// When the daemon started.
    pub fn started_at(&self) -> SystemTime {
        self.started_at
    }

    /// Re-reads the resource files, as on `SIGHUP`, and logs the result.
    pub async fn reload(&self) -> Result<WriteResult, WriteError> {
        let manager = Arc::clone(&self.manager);
        let result = tokio::task::spawn_blocking(move || manager.reload(false))
            .await
            .unwrap_or_else(|e| Err(WriteError::Internal(format!("reload failed: {e}"))));
        match &result {
            Ok(r) if r.changes.is_empty() => {
                tracing::info!(revision = r.revision, "resources reloaded; nothing changed");
            }
            Ok(_) => {}
            Err(e) => tracing::error!(
                error = %e,
                revision = self.manager.revision(),
                "reload rejected; the running configuration stays"
            ),
        }
        result
    }

    /// Stops gracefully (spec 6.1): stops accepting connections, answers
    /// new streams with `SHUTTING_DOWN`, waits up to the drain timeout for
    /// the streams in flight, then closes every connection.
    pub async fn stop(mut self) {
        tracing::info!("stopping");
        // The link closes with 1001 (bounded by the close wait) while the
        // connectors drain, so neither waits for the other.
        let link = self
            .link
            .take()
            .map(|link| tokio::task::spawn_blocking(move || link.stop()));
        let _ = self.shutdown.send(true);
        let listened = !self.accept.is_empty();
        for task in self.accept {
            let _ = task.await;
        }
        if let Some(link) = link {
            let _ = link.await;
        }
        if listened {
            let _ = std::fs::remove_file(&self.socket);
        }
        tracing::info!(
            in_flight = self
                .stats
                .streams_in_flight
                .load(std::sync::atomic::Ordering::Relaxed),
            "stopped"
        );
    }
}

/// Binds the Unix socket with mode 0660 (spec 5.1). A stale socket file
/// left by a crash is replaced; a socket another process listens on is not.
fn bind_unix(path: &Path) -> Result<UnixListener, String> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        state_fs::create_dir_mode(dir, 0o750)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(format!(
                    "connector.socket {} is in use: another shriked is running",
                    path.display()
                ));
            }
            std::fs::remove_file(path)
                .map_err(|e| format!("cannot remove stale socket {}: {e}", path.display()))?;
        }
        Ok(_) => {
            return Err(format!(
                "connector.socket {} exists and is not a socket",
                path.display()
            ));
        }
        Err(_) => {}
    }
    let l = UnixListener::bind(path)
        .map_err(|e| format!("cannot listen on connector.socket {}: {e}", path.display()))?;
    state_fs::set_mode(path, 0o660)
        .map_err(|e| format!("cannot set the mode of {}: {e}", path.display()))?;
    Ok(l)
}

async fn accept_loop(
    listener: Listener,
    name: &'static str,
    shared: Arc<Shared>,
    slots: Arc<Semaphore>,
) {
    let mut shutdown = shared.shutdown.clone();
    let mut conns = JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        let accepted = tokio::select! {
            r = accept(&listener) => r,
            _ = shutdown.changed() => break,
        };
        let io = match accepted {
            Ok(io) => io,
            Err(e) => {
                // Usually out of file descriptors: wait instead of spinning.
                tracing::warn!(listener = name, error = %e, "accepting a connection failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        // Beyond the connection limit, close at once (C2): the connector
        // applies its fail mode and retries.
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(
                listener = name,
                "connection limit reached; connection closed"
            );
            continue;
        };
        let shared = Arc::clone(&shared);
        match io {
            Io::Unix(s) => conns.spawn(async move {
                conn::serve(s, shared, name, None).await;
                drop(permit);
            }),
            Io::Tcp(s) => conns.spawn(async move {
                let _ = s.set_nodelay(true);
                let peer = s.peer_addr().ok();
                conn::serve(s, shared, name, peer).await;
                drop(permit);
            }),
        };
    }
    drop(listener);
    // Connections close themselves once their streams in flight are
    // answered; whatever is left after the drain timeout is dropped.
    let drain = async { while conns.join_next().await.is_some() {} };
    if tokio::time::timeout(shared.limits.drain_timeout, drain)
        .await
        .is_err()
    {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

enum Io {
    Unix(tokio::net::UnixStream),
    Tcp(tokio::net::TcpStream),
}

async fn accept(l: &Listener) -> io::Result<Io> {
    match l {
        Listener::Unix(l) => l.accept().await.map(|(s, _)| Io::Unix(s)),
        Listener::Tcp(l) => l.accept().await.map(|(s, _)| Io::Tcp(s)),
    }
}

/// Detach at start without a `control_plane` block (C10 "Unassigned,
/// unreachable, detached" rule 2): the delivered resources are adopted as
/// api resources, then `delivery.json` is deleted; the credential stays,
/// so re-attaching needs no token. A detach that fails to validate is
/// logged and leaves `delivery.json`, so the next start tries again.
fn detach(manager: &ConfigManager, state_dir: &Path) -> Result<(), String> {
    match manager.detach() {
        Ok(_) => {}
        Err(crate::manager::WriteError::Internal(m)) => return Err(m),
        Err(e) => {
            tracing::error!(error = %e, "no control_plane block, but the delivered resources cannot be adopted; they stay delivered until the next start");
            return Ok(());
        }
    }
    let file = crate::link::delivery_file(state_dir);
    match std::fs::remove_file(&file) {
        Ok(()) => tracing::info!(file = %file.display(), "delivery state deleted (detached)"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(file = %file.display(), error = %e, "cannot delete the delivery state");
        }
    }
    Ok(())
}
