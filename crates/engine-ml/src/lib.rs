//! The ML engine runtime (spec 9): model bundles, ONNX Runtime sessions and
//! the scoring path.
//!
//! - [`bundle`]: loads a model bundle (`.swm`) with every check of contract
//!   C6 (`dev-docs/contracts/model-bundle.md`), in order, with its stable
//!   error code.
//! - [`session`]: the ONNX Runtime environment and sessions (spec 9.2).

pub mod bundle;
pub mod session;
