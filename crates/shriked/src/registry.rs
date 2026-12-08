//! The engine factories compiled into this build (spec 4), and the
//! dependencies handed to each build.
//!
//! The state store, the artifact store and the metrics registry given to
//! engines are placeholders: none of the engines that exist yet uses them.
//! The metrics registry comes with the local API and metrics (W6), the
//! artifact store with the ML engine (W12), the state store with learning
//! mode (M2). Each is one type here to replace.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use shrike_core::{
    Artifact, ArtifactRef, ArtifactStore, Counter, EngineDeps, EngineFactory, Gauge, Histogram,
    MetricsError, MetricsRegistry, StateStore, StoreError, is_valid_engine_kind,
};

/// The registered engine kinds.
#[derive(Clone, Default)]
pub struct Registry {
    factories: BTreeMap<&'static str, Arc<dyn EngineFactory>>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.factories.keys()).finish()
    }
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Registry::default()
    }

    /// The engines of this build: `noop` with the `noop` feature. The ML
    /// engine joins with W12.
    pub fn builtin() -> Self {
        #[allow(unused_mut)]
        let mut r = Registry::new();
        #[cfg(feature = "noop")]
        r.register(Arc::new(engine_noop::NoopFactory))
            .unwrap_or_else(|e| unreachable!("{e}"));
        r
    }

    /// Adds a factory. Fails on an invalid kind (contract C1:
    /// `^[a-z][a-z0-9_]{0,61}$`) or a kind registered twice.
    pub fn register(&mut self, factory: Arc<dyn EngineFactory>) -> Result<(), String> {
        let kind = factory.kind();
        if !is_valid_engine_kind(kind) {
            return Err(format!("engine kind {kind:?} is not valid"));
        }
        if self.factories.contains_key(kind) {
            return Err(format!("engine kind {kind} is registered twice"));
        }
        self.factories.insert(kind, factory);
        Ok(())
    }

    /// The factory of `kind`.
    pub fn get(&self, kind: &str) -> Option<&Arc<dyn EngineFactory>> {
        self.factories.get(kind)
    }

    /// The registered kinds, sorted.
    pub fn kinds(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.factories.keys().copied()
    }
}

/// The dependencies for building engine config `config` of kind `kind`.
pub(crate) fn deps(config: &str, kind: &str) -> EngineDeps {
    EngineDeps {
        state: Arc::new(NoState),
        artifacts: Arc::new(NoArtifacts),
        metrics: Arc::new(NoMetrics),
        span: tracing::info_span!("engine", config = config, engine = kind),
    }
}

/// Placeholder until learning mode (M2) needs a state store.
struct NoState;

impl StateStore for NoState {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError::new(
            "the state store is not available in this build",
        ))
    }
    fn put(&self, _: &[u8], _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::new(
            "the state store is not available in this build",
        ))
    }
    fn delete(&self, _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::new(
            "the state store is not available in this build",
        ))
    }
}

/// Placeholder until the ML engine (W12) needs artifacts.
struct NoArtifacts;

impl ArtifactStore for NoArtifacts {
    fn open(&self, r: &ArtifactRef) -> Result<Artifact, StoreError> {
        Err(StoreError::new(format!(
            "artifact {r} not found: the artifact store is not available in this build"
        )))
    }
}

/// Placeholder until the metrics endpoint (W6): series are accepted and
/// dropped.
struct NoMetrics;

struct Nop;
impl Counter for Nop {
    fn inc_by(&self, _: u64) {}
}
impl Gauge for Nop {
    fn set(&self, _: f64) {}
}
impl Histogram for Nop {
    fn observe(&self, _: f64) {}
}

impl MetricsRegistry for NoMetrics {
    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError> {
        Ok(Arc::new(Nop))
    }
    fn gauge(&self, _: &str, _: &str, _: &[(&str, &str)]) -> Result<Arc<dyn Gauge>, MetricsError> {
        Ok(Arc::new(Nop))
    }
    fn histogram(
        &self,
        _: &str,
        _: &str,
        _: &[(&str, &str)],
        _: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError> {
        Ok(Arc::new(Nop))
    }
}
