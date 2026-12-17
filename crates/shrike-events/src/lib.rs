//! The event store of `shriked` (spec 6.7, contract C7,
//! `dev-docs/contracts/events.md`).
//!
//! - [`Recorder`] receives every finished transaction after its verdict was
//!   sent, decides whether it is worth an event, redacts it
//!   ([`Redactor`]) and queues it for the writer thread without ever
//!   blocking. Drops are counted in [`Counters`] (C8).
//! - The writer thread inserts batches into SQLite and runs retention
//!   ([`store::Writer`]).
//! - [`EventStore`] is the read side for the event endpoints (W7b): list
//!   with the C3 filters and cursor, get, summary, set-label.
//! - [`export::export`] writes `shriked events export`'s directory.
//!
//! See the crate README for the design and the benchmark.

pub mod export;
pub mod queue;
pub mod record;
pub mod redact;
pub mod store;
pub mod time;

pub use queue::{Counters, Recorder, Settings};
pub use record::{Event, Label};
pub use redact::{Redacted, Redactor};
pub use store::{
    ClientFilter, EventPage, EventStore, Filter, Group, GroupBy, GroupField, LabelError,
    LabelException, OpenError, PAGE_BUDGET, READ_BUDGET, SUMMARY_BUDGET, StoreError, StoredEvent,
    Summary, db_path,
};
