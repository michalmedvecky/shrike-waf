//! The ML engine (spec 9): the `ml` engine kind, model bundles, ONNX
//! Runtime sessions and the scoring path.
//!
//! - [`engine`]: [`MlFactory`] and the instances it builds; the scoring path
//!   of spec 9.1 (prefilter, cache, windows, one batch, aggregation, the
//!   `max_windows` budget).
//! - [`config`]: the engine config `spec` (spec 9.5) and its JSON Schema.
//! - [`bundle`]: loads a model bundle (`.swm`) with every check of contract
//!   C6 (`dev-docs/contracts/model-bundle.md`), in order, with its stable
//!   error code.
//! - [`session`]: the ONNX Runtime environment and sessions (spec 9.2).
//! - [`pool`]: the bounded inference worker pool (spec 9.2).
//! - [`cache`]: the score cache (spec 9.1 step 3).

pub mod bundle;
pub mod cache;
pub mod config;
pub mod engine;
pub mod pool;
pub mod session;

pub use engine::{KIND, MlEngine, MlFactory};
