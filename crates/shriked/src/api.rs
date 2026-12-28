//! The local admin API and metrics (spec 7, 6.8; W6): the `shrike-api`
//! server mounted on a running daemon. This file adapts the daemon to
//! [`shrike_api::Backend`]; everything HTTP is in `shrike-api`.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use serde_json::{Map, Value, json};
use shrike_api::metrics::{Encoder, Type};
use shrike_api::{
    Auth, Backend, LabelChange, LabelWritten, Precondition, Stored, ValidationError, WriteError,
    WriteResult,
};
use shrike_core::{Engine, Health};
use shrike_events::EventStore;

use crate::config::{ApiAuth, DaemonConfig, Instance};
use crate::connections::Connections;
use crate::events::Events;
use crate::manager::{self, ConfigManager};
use crate::resource::{Kind, Origin, Resource};
use crate::revision::{Cause, Operation};
use crate::stats::Stats;
use crate::{Daemon, log};

/// Where the packages install artifacts (spec 6.6).
pub const BUILTIN_ARTIFACTS_DIR: &str = "/usr/share/shrike/artifacts";

/// The source commit, when the build sets `SHRIKE_COMMIT` (packaging,
/// W15); `unknown` otherwise.
pub const COMMIT: &str = match option_env!("SHRIKE_COMMIT") {
    Some(c) => c,
    None => "unknown",
};

/// Starts the admin API for `daemon` as `config.api` says (spec 6.2):
/// reads or generates the token, listens on `api.listen`. TLS for the API
/// is not in this build, so [`DaemonConfig::validate`] refuses `api.tls`
/// and any non-loopback `api.listen`. `events` is the event store, when
/// the daemon runs one.
pub async fn start(
    config: &DaemonConfig,
    daemon: &Daemon,
    events: Option<Events>,
) -> Result<shrike_api::Server, String> {
    start_with(config, daemon, events, PathBuf::from(BUILTIN_ARTIFACTS_DIR)).await
}

/// [`start`] with packaged artifacts read from `builtin_artifacts_dir`
/// (tests).
pub async fn start_with(
    config: &DaemonConfig,
    daemon: &Daemon,
    events: Option<Events>,
    builtin_artifacts_dir: PathBuf,
) -> Result<shrike_api::Server, String> {
    // `DaemonConfig::load` already validated; a config built in code may
    // not have been, and the start-up rules (no TLS, loopback only) must
    // hold before anything listens.
    config.validate()?;
    let auth = match config.api.auth {
        ApiAuth::None => Auth::None,
        ApiAuth::Token => {
            let path = config.api.token_file.clone();
            let token =
                tokio::task::spawn_blocking(move || shrike_api::load_or_create_token(&path))
                    .await
                    .map_err(|e| format!("reading the API token failed: {e}"))??;
            Auth::Token(token)
        }
    };
    let backend = Arc::new(DaemonBackend {
        manager: Arc::clone(daemon.manager()),
        stats: Arc::clone(daemon.stats()),
        connections: Arc::clone(daemon.connections()),
        started_at: daemon.started_at(),
        instance: config.instance.clone(),
        events,
        link: daemon.link().cloned(),
    });
    shrike_api::serve(
        shrike_api::Config {
            listen: config.api.listen,
            auth,
            metrics_public: config.api.metrics_public,
            artifacts_dir: config.state_dir.join("artifacts"),
            builtin_artifacts_dir,
        },
        backend,
        Arc::clone(daemon.stats().registry()),
    )
    .await
}

struct DaemonBackend {
    manager: Arc<ConfigManager>,
    stats: Arc<Stats>,
    connections: Arc<Connections>,
    started_at: SystemTime,
    instance: Instance,
    events: Option<Events>,
    link: Option<Arc<crate::link::Shared>>,
}

fn api_kind(k: Kind) -> shrike_api::Kind {
    match k {
        Kind::Site => shrike_api::Kind::Site,
        Kind::Policy => shrike_api::Kind::Policy,
        Kind::EngineConfig => shrike_api::Kind::EngineConfig,
        Kind::Exception => shrike_api::Kind::Exception,
    }
}

fn daemon_kind(k: shrike_api::Kind) -> Kind {
    match k {
        shrike_api::Kind::Site => Kind::Site,
        shrike_api::Kind::Policy => Kind::Policy,
        shrike_api::Kind::EngineConfig => Kind::EngineConfig,
        shrike_api::Kind::Exception => Kind::Exception,
    }
}

fn result(r: manager::WriteResult) -> WriteResult {
    WriteResult {
        revision: r.revision,
        dry_run: r.dry_run,
        changes: r
            .changes
            .into_iter()
            .map(|c| shrike_api::Change {
                kind: api_kind(c.kind),
                name: c.name,
                operation: match c.operation {
                    Operation::Created => shrike_api::Operation::Created,
                    Operation::Updated => shrike_api::Operation::Updated,
                    Operation::Deleted => shrike_api::Operation::Deleted,
                    Operation::Replaced => shrike_api::Operation::Replaced,
                },
                origin: c.origin.map(Origin::as_str),
            })
            .collect(),
        skipped: None,
    }
}

fn error(e: manager::WriteError) -> WriteError {
    use manager::WriteError as E;
    match e {
        E::Invalid(errors) => WriteError::Invalid(
            errors
                .into_iter()
                .map(|v| ValidationError {
                    path: v.path,
                    message: v.message,
                    kind: v.kind.map(api_kind),
                    name: v.name,
                    file: v.file.map(|f| f.display().to_string()),
                    line: v.line,
                })
                .collect(),
        ),
        E::ReadOnly {
            kind,
            name,
            file,
            control_plane,
        } => WriteError::ReadOnly {
            kind: api_kind(kind),
            name,
            file: file.map(|f| f.display().to_string()),
            control_plane: control_plane.map(|cp| (cp.url, cp.config_set)),
        },
        E::NotFound { kind, name } => {
            WriteError::NotFound(format!("{kind} {name:?} does not exist"))
        }
        E::InUse {
            kind,
            name,
            referrers,
        } => WriteError::InUse {
            kind: api_kind(kind),
            name,
            referrers: referrers
                .into_iter()
                .map(|(k, n)| (api_kind(k), n))
                .collect(),
        },
        E::RevisionNotKept(n) => WriteError::NotFound(format!(
            "revision {n} is not kept (the daemon keeps the last {}); list them with GET /v1/revisions",
            crate::revision::KEEP
        )),
        E::PreconditionFailed(m) => WriteError::PreconditionFailed(m),
        E::Internal(m) => WriteError::Internal(m),
    }
}

/// Parses a resource from the API's JSON; `prefix` is the JSON Pointer of
/// the resource in the request body.
fn parse(body: Value, prefix: &str) -> Result<Resource, ValidationError> {
    let kind = body
        .get("kind")
        .and_then(Value::as_str)
        .and_then(shrike_api::Kind::parse);
    let name = body.get("name").and_then(Value::as_str).map(str::to_owned);
    Resource::from_json(body).map_err(|issue| ValidationError {
        path: format!("{prefix}{}", issue.path),
        message: issue.message,
        kind,
        name,
        file: None,
        line: None,
    })
}

/// The C3 `Status` without `control_plane` (the admin API and the
/// control plane link add it).
pub(crate) fn status_json(
    manager: &ConfigManager,
    connections: &Connections,
    instance: &Instance,
    started_at: SystemTime,
) -> Value {
    let connectors: Vec<Value> = connections
        .list()
        .into_iter()
        .map(|c| {
            let mut m = Map::new();
            m.insert("kind".into(), c.kind.into());
            if let Some(pid) = c.pid {
                m.insert("pid".into(), pid.into());
            }
            if let Some(a) = c.address {
                m.insert(
                    "address".into(),
                    json!({"address": a.ip().to_string(), "port": a.port()}),
                );
            }
            m.insert(
                "connected_at".into(),
                log::format_time(c.connected_at).into(),
            );
            m.insert("streams_in_flight".into(), c.streams_in_flight.into());
            Value::Object(m)
        })
        .collect();
    let engines: Vec<Value> = manager
        .engines()
        .into_iter()
        .map(|(config, kind, engine)| {
            let mut m = match serde_json::to_value(health(&engine)) {
                Ok(Value::Object(m)) => m,
                _ => Map::new(),
            };
            m.insert("config".into(), config.into());
            m.insert("engine".into(), kind.into());
            let phases = std::panic::catch_unwind(AssertUnwindSafe(|| engine.phases()))
                .map(|p| p.iter().map(|p| p.as_str()).collect::<Vec<_>>())
                .unwrap_or_default();
            m.insert("phases".into(), phases.into());
            Value::Object(m)
        })
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commit": COMMIT,
        "instance": {"name": instance.name, "labels": instance.labels},
        "started_at": log::format_time(started_at),
        "revision": manager.revision(),
        "connectors": connectors,
        "engines": engines,
    })
}

/// An engine's health without letting a panicking engine take the API
/// down (contract C1: engine code runs guarded).
fn health(engine: &Arc<dyn Engine>) -> Health {
    std::panic::catch_unwind(AssertUnwindSafe(|| engine.health())).unwrap_or_else(|_| {
        Health::Failed {
            reason: "the engine panicked while reporting its health".into(),
        }
    })
}

impl Backend for DaemonBackend {
    fn events(&self) -> Option<Arc<EventStore>> {
        self.events.as_ref().and_then(|e| e.store().cloned())
    }

    fn label_exceptions(
        &self,
        change: LabelChange,
        dry_run: bool,
    ) -> Result<LabelWritten, WriteError> {
        let mut derived = Vec::with_capacity(change.derived.len());
        let mut errors = Vec::new();
        for body in change.derived {
            match parse(body, "") {
                Ok(r) => derived.push(r),
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            return Err(WriteError::Invalid(errors));
        }
        let l = self
            .manager
            .label(derived, &change.previous, shrike_api::etag, dry_run)
            .map_err(error)?;
        Ok(LabelWritten {
            result: result(l.result),
            exceptions: l.exceptions,
            kept: l.kept,
            owned: l.owned,
        })
    }

    fn status(&self) -> Value {
        let mut status = status_json(
            &self.manager,
            &self.connections,
            &self.instance,
            self.started_at,
        );
        if let (Some(link), Some(o)) = (&self.link, status.as_object_mut()) {
            o.insert("control_plane".into(), link.to_json());
        }
        status
    }

    fn ready(&self) -> Result<(), String> {
        if self.manager.revision() == 0 {
            return Err(
                "no configuration is active, so every request is allowed uninspected; the log says why the resources were rejected"
                    .into(),
            );
        }
        Ok(())
    }

    fn engines(&self) -> Vec<shrike_api::Engine> {
        let r = self.manager.registry();
        r.kinds()
            .filter_map(|k| {
                r.get(k).map(|f| shrike_api::Engine {
                    kind: k.to_owned(),
                    version: f.version().to_owned(),
                })
            })
            .collect()
    }

    fn engine_schema(&self, kind: &str) -> Option<Value> {
        let f = self.manager.registry().get(kind)?;
        std::panic::catch_unwind(AssertUnwindSafe(|| f.config_schema())).ok()
    }

    fn list(&self, kind: shrike_api::Kind) -> Vec<Stored> {
        self.manager
            .list(daemon_kind(kind))
            .into_iter()
            .map(|(value, file)| Stored { value, file })
            .collect()
    }

    fn get(&self, kind: shrike_api::Kind, name: &str) -> Option<Stored> {
        self.manager
            .get(daemon_kind(kind), name)
            .map(|(value, file)| Stored { value, file })
    }

    fn put(
        &self,
        body: Value,
        dry_run: bool,
        precondition: Precondition,
    ) -> Result<(WriteResult, Value), WriteError> {
        let resource = parse(body, "").map_err(|e| WriteError::Invalid(vec![e]))?;
        let stored = resource.to_json(Origin::Api);
        let r = self
            .manager
            .put_if(resource, dry_run, |cur| precondition(cur.as_ref()))
            .map_err(error)?;
        Ok((result(r), stored))
    }

    fn apply(&self, resources: Vec<Value>, dry_run: bool) -> Result<WriteResult, WriteError> {
        let mut parsed = Vec::with_capacity(resources.len());
        let mut errors = Vec::new();
        for (i, body) in resources.into_iter().enumerate() {
            match parse(body, &format!("/resources/{i}")) {
                Ok(r) => parsed.push(r),
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            return Err(WriteError::Invalid(errors));
        }
        self.manager
            .apply(parsed, Cause::Apply, dry_run)
            .map(result)
            .map_err(error)
    }

    fn delete(
        &self,
        kind: shrike_api::Kind,
        name: &str,
        dry_run: bool,
        precondition: Precondition,
    ) -> Result<WriteResult, WriteError> {
        self.manager
            .delete_if(daemon_kind(kind), name, dry_run, |cur| {
                precondition(Some(&cur))
            })
            .map(result)
            .map_err(error)
    }

    fn reload(&self, dry_run: bool) -> Result<WriteResult, WriteError> {
        if let Some(events) = &self.events
            && !dry_run
        {
            events.warn_if_unredacted();
        }
        let r = self.manager.reload(dry_run);
        if let Err(e) = &r {
            tracing::error!(error = %e, "reload through the API rejected; the running configuration stays");
        }
        r.map(result).map_err(error)
    }

    fn rollback(&self, revision: u64, dry_run: bool) -> Result<WriteResult, WriteError> {
        let r = self.manager.rollback(revision, dry_run).map_err(error)?;
        let skipped = r
            .skipped
            .iter()
            .map(|(k, n)| shrike_api::Referrer {
                kind: api_kind(*k),
                name: n.clone(),
            })
            .collect();
        let mut out = result(r);
        out.skipped = Some(skipped);
        Ok(out)
    }

    fn revisions(&self) -> Vec<Value> {
        self.manager
            .revisions()
            .iter()
            .filter_map(|r| serde_json::to_value(r).ok())
            .collect()
    }

    fn revision(&self, revision: u64) -> Option<Value> {
        self.manager
            .get_revision(revision)
            .and_then(|r| serde_json::to_value(r).ok())
    }

    fn artifact_revisions(&self, _reference: &str) -> Vec<u64> {
        // No engine of this build opens artifacts (the artifact store given
        // to engines is a placeholder until the ML engine, W12), so no
        // revision references one.
        Vec::new()
    }

    fn metrics(&self, enc: &mut Encoder) {
        let s = &self.stats;
        s.prune();
        let get = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed) as f64;
        let one = |enc: &mut Encoder, name: &str, help: &str, kind: Type, v: f64| {
            enc.family(name, help, kind);
            enc.sample(name, &[], v);
        };
        let version = env!("CARGO_PKG_VERSION");
        enc.family(
            "shrike_build_info",
            "Always 1; the labels say which build runs.",
            Type::Gauge,
        );
        enc.sample(
            "shrike_build_info",
            &[("version", version), ("commit", COMMIT)],
            1.0,
        );
        one(
            enc,
            "shrike_config_revision",
            "The active revision number.",
            Type::Gauge,
            self.manager.revision() as f64,
        );
        // One counter per listener, each incremented before it is
        // decremented by the same task, so neither goes below zero.
        let open = |c: &std::sync::atomic::AtomicI64| c.load(Ordering::Relaxed).max(0) as f64;
        enc.family(
            "shrike_connector_connections",
            "Open connector connections, by listener.",
            Type::Gauge,
        );
        enc.sample(
            "shrike_connector_connections",
            &[("kind", "tcp")],
            open(&s.tcp_connections),
        );
        enc.sample(
            "shrike_connector_connections",
            &[("kind", "unix")],
            open(&s.unix_connections),
        );
        one(
            enc,
            "shrike_connector_protocol_errors_total",
            "Connections closed for a malformed frame or a session error.",
            Type::Counter,
            get(&s.protocol_errors),
        );
        let engines = self.manager.engines();
        if !engines.is_empty() {
            enc.family(
                "shrike_engine_health",
                "Health of each engine instance: 2 ready, 1 degraded, 0 failed.",
                Type::Gauge,
            );
            for (config, kind, engine) in &engines {
                let v = match health(engine) {
                    Health::Ready => 2.0,
                    Health::Degraded { .. } => 1.0,
                    _ => 0.0,
                };
                enc.sample(
                    "shrike_engine_health",
                    &[("engine", kind), ("config", config)],
                    v,
                );
            }
        }
        one(
            enc,
            "shrike_engine_foreign_reasons_total",
            "Decisions whose reason does not start with the engine's kind (a bug in an engine).",
            Type::Counter,
            get(&s.foreign_reasons),
        );
        one(
            enc,
            "shrike_log_phase_dropped_total",
            "Transactions whose log phase was skipped because its queue was full.",
            Type::Counter,
            get(&s.log_phase_dropped),
        );
        one(
            enc,
            "shrike_streams_aborted_total",
            "Streams the connector aborted.",
            Type::Counter,
            get(&s.aborted),
        );
        one(
            enc,
            "shrike_streams_in_flight",
            "Streams waiting for a verdict.",
            Type::Gauge,
            s.streams_in_flight.load(Ordering::Relaxed) as f64,
        );
        one(
            enc,
            "shrike_streams_overloaded_total",
            "Streams refused with OVERLOADED at the stream limit, before any site is known.",
            Type::Counter,
            get(&s.streams_overloaded),
        );
        one(
            enc,
            "shrike_unknown_site_requests_total",
            "Requests whose site name resolved to no Site and no default Site; allowed.",
            Type::Counter,
            get(&s.unknown_site),
        );
        // The event store (C8 "Event store"); zero without one.
        let counters = self.events.as_ref().map(|e| e.counters());
        let ev = |f: fn(&shrike_events::Counters) -> &std::sync::atomic::AtomicU64| {
            counters.map_or(0.0, |c| get(f(c)))
        };
        one(
            enc,
            "shrike_events_written_total",
            "Events committed to the store.",
            Type::Counter,
            ev(|c| &c.written),
        );
        enc.family(
            "shrike_events_dropped_total",
            "Events lost: the queue was full, or the batch could not be written.",
            Type::Counter,
        );
        enc.sample(
            "shrike_events_dropped_total",
            &[("reason", "queue_full")],
            ev(|c| &c.dropped_queue_full),
        );
        enc.sample(
            "shrike_events_dropped_total",
            &[("reason", "store_error")],
            ev(|c| &c.dropped_store_error),
        );
        one(
            enc,
            "shrike_events_redaction_disabled",
            "1 while events.redaction is none (lab and honeypot instances only), else 0.",
            Type::Gauge,
            if self.events.as_ref().is_some_and(Events::redaction_off) {
                1.0
            } else {
                0.0
            },
        );
        // C8: only with a control_plane block.
        if let Some(link) = &self.link {
            link.metrics(enc);
        }
    }
}
