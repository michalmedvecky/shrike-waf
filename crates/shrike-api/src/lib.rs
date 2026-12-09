//! The local admin API of `shriked` (spec 7, contract C3) and its
//! Prometheus metrics (spec 6.8, contract C8).
//!
//! `shriked` mounts it: it implements [`Backend`] over its configuration
//! manager and counters and calls [`serve`]. This crate holds everything
//! that is HTTP: the forgery checks, token authentication and its rate
//! limit, routing, problem details, `ETag` and `If-Match`, pagination, the
//! artifact files, and the metrics registry with the text format. It does
//! not depend on `shriked`.
//!
//! The event endpoints (W7) are not served yet: they answer `404`.

pub mod artifacts;
pub mod auth;
pub mod backend;
mod handlers;
pub mod metrics;
mod problem;
mod process;
mod server;

pub use auth::load_or_create_token;
pub use backend::{
    Backend, Change, Engine, Kind, Operation, Precondition, Stored, ValidationError, WriteError,
    WriteResult,
};
pub use handlers::MAX_JSON_BYTES;
pub use server::{Auth, Config, Server, serve};

/// RFC 3339 in UTC with milliseconds, as every API timestamp (C3
/// `Timestamp`).
pub fn format_time(t: std::time::SystemTime) -> String {
    handlers::format_time(t)
}
