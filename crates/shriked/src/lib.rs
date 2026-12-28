//! The Shrike daemon, `shriked` (spec section 6).
//!
//! It serves the connector protocol (spec 5, contract C2) on a Unix socket,
//! runs each request through the pipeline of `shrike-core`, and sends back
//! a verdict. Its security behaviour comes from resources (spec 6.3), which
//! are validated and activated atomically as change sets, each activated
//! change recorded as a revision (spec 6.5).
//!
//! The library form exists for the binary in `main.rs`, for the
//! integration tests, and as the seams for the event store (W7, through
//! [`ReportSink`] and [`events::Events`]). The local API and metrics (W6)
//! are the `shrike-api` crate, mounted by [`api::start`]. See
//! `dev-docs/daemon.md`.

pub mod api;
pub mod config;
mod conn;
pub mod connections;
mod daemon;
pub mod events;
mod id;
pub mod link;
pub mod log;
pub mod manager;
pub mod notify;
mod parse_error;
pub mod registry;
pub mod report;
pub mod resource;
pub mod revision;
mod site_notices;
mod state_fs;
pub mod stats;
mod yaml;

pub use config::DaemonConfig;
pub use conn::Limits;
pub use daemon::{Daemon, Options};
pub use manager::{ConfigManager, ValidationError, WriteError, WriteResult};
pub use registry::Registry;
pub use report::{NoEvents, ReportSink};
pub use resource::{Kind, Origin, Resource};
pub use revision::{Cause, Change, Operation, Revision};
pub use stats::Stats;
