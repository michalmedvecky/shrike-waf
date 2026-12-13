//! Transaction model and engine interface shared by the daemon and all
//! engines (spec sections 3 and 4).
//!
//! This crate is contract C1 (`dev-docs/contracts/core.md`): its rustdoc is
//! the contract between team 1 (daemon), team 2 (engines) and team 3 (local
//! API and events). It holds types and traits, and the pipeline that runs
//! them:
//!
//! - [`transaction`]: one HTTP request as the daemon received it.
//! - [`normalised`]: the flat field list engines inspect, and how a field is
//!   identified in exceptions and findings.
//! - [`phase`]: when an engine is called.
//! - [`decision`]: what an engine returns.
//! - [`policy`]: modes, fail modes and final actions the pipeline works with.
//! - [`engine`]: the [`EngineFactory`] and [`Engine`] traits and what the
//!   pipeline hands to them.
//! - [`store`]: the services an engine gets in [`EngineDeps`]: state,
//!   artifacts and metrics.
//! - [`normaliser`]: builds the normalised view (spec 3.2, contract C5,
//!   `dev-docs/contracts/normaliser.md`); also usable without a
//!   [`Transaction`], for the Python bindings and the training pipeline.
//! - [`prefilter`]: which fields the ML engine clears without scoring
//!   (spec 9.1 step 2, contract C6): every supported [`Prefilter`] version,
//!   and the newest, [`PREFILTER_VERSION`].
//! - [`window`]: how the ML engine cuts a field into windows and token
//!   sequences for the model (spec 9.1 step 4, 9.2, contract C6). Both are
//!   also used by the training pipeline through the Python bindings.
//! - [`pipeline`]: runs a transaction through a site's engines (spec 3.5,
//!   3.6, 6.4). Used by the daemon; engines do not need it. Behind the
//!   default-on cargo feature `pipeline`, which pulls in tokio.
//!
//! # Writing an engine
//!
//! An engine crate implements [`EngineFactory`] once per engine kind and
//! [`Engine`] for the instances it builds. The daemon registers the factory at
//! start, calls [`EngineFactory::build`] for every `EngineConfig` resource of
//! that kind, and runs the instances in policy order.
//!
//! ```
//! use std::sync::Arc;
//! use shrike_core::{
//!     async_trait, ConfigError, Decision, Engine, EngineCx, EngineDeps, EngineError,
//!     EngineFactory, Health, Phase, PhaseSet, Reason, Score, Transaction, Verdict,
//! };
//!
//! struct AlwaysPassFactory;
//!
//! impl EngineFactory for AlwaysPassFactory {
//!     fn kind(&self) -> &'static str {
//!         "pass"
//!     }
//!     fn version(&self) -> &'static str {
//!         env!("CARGO_PKG_VERSION")
//!     }
//!     fn config_schema(&self) -> serde_json::Value {
//!         serde_json::json!({"type": "object", "additionalProperties": false})
//!     }
//!     fn build(
//!         &self,
//!         spec: &serde_json::Value,
//!         _deps: &EngineDeps,
//!     ) -> Result<Arc<dyn Engine>, ConfigError> {
//!         if spec.as_object().is_none_or(|m| !m.is_empty()) {
//!             return Err(ConfigError::single("", "must be an empty object"));
//!         }
//!         Ok(Arc::new(AlwaysPass))
//!     }
//! }
//!
//! struct AlwaysPass;
//!
//! const REASON: Reason = Reason::from_static("pass.none");
//!
//! #[async_trait]
//! impl Engine for AlwaysPass {
//!     fn phases(&self) -> PhaseSet {
//!         PhaseSet::single(Phase::RequestHeaders)
//!     }
//!     async fn inspect(
//!         &self,
//!         _phase: Phase,
//!         _tx: &Transaction,
//!         _cx: &mut EngineCx<'_>,
//!     ) -> Result<Decision, EngineError> {
//!         Ok(Decision::new(Verdict::Pass, Score::ZERO, REASON, "nothing to report"))
//!     }
//!     fn health(&self) -> Health {
//!         Health::Ready
//!     }
//! }
//! ```

#![forbid(unsafe_code)]

pub mod decision;
pub mod engine;
pub mod normalised;
pub mod normaliser;
pub mod phase;
#[cfg(feature = "pipeline")]
pub mod pipeline;
pub mod policy;
pub mod prefilter;
pub mod store;
pub mod transaction;
pub mod window;

pub mod base64;

/// Attribute macro for implementing [`Engine`], re-exported so that engine
/// crates use the same version as this crate.
pub use async_trait::async_trait;
/// Cheaply cloneable byte buffer used for all request data, re-exported for
/// engine crates.
pub use bytes::Bytes;

pub use decision::{
    Decision, Finding, InvalidFinding, InvalidReason, InvalidScore, InvalidTag, Reason, Score,
    Verdict,
};
pub use engine::{
    ConfigError, ConfigIssue, Engine, EngineCx, EngineDeps, EngineError, EngineErrorKind,
    EngineFactory, Health, Outcome, is_valid_engine_kind,
};
pub use normalised::{
    Field, FieldRef, FieldSpan, InvalidFieldRef, LocationKind, NORMALISER_VERSION, NormalisedView,
    SpanSource,
};
pub use phase::{Phase, PhaseSet};
pub use policy::{Action, FailMode, FailureReason, Mode};
pub use prefilter::{PREFILTER_VERSION, Prefilter};
pub use store::{
    Artifact, ArtifactRef, ArtifactStore, Counter, Gauge, Histogram, InvalidArtifactRef,
    MetricsError, MetricsRegistry, Sha256Digest, StateStore, StoreError,
};
pub use transaction::{
    BodyState, Client, Header, HttpVersion, ParseTransactionIdError, Request, Transaction,
    TransactionId,
};
