//! Transaction model and engine interface shared by the daemon and all
//! engines (spec sections 3 and 4).
//!
//! - [`transaction`]: one HTTP request as the daemon received it.
//! - [`normalised`]: the flat field list engines inspect, and how a field is
//!   identified in exceptions and findings.
//! - [`phase`]: when an engine is called.
//! - [`decision`]: what an engine returns.
//! - [`policy`]: modes, fail modes and final actions the pipeline works with.

#![forbid(unsafe_code)]

pub mod decision;
pub mod normalised;
pub mod phase;
pub mod policy;
pub mod transaction;

mod lossy;

/// Cheaply cloneable byte buffer used for all request data, re-exported for
/// engine crates.
pub use bytes::Bytes;

pub use decision::{Decision, Finding, InvalidReason, InvalidScore, Reason, Score, Verdict};
pub use normalised::{Field, FieldRef, LocationKind, NORMALISER_VERSION, NormalisedView};
pub use phase::{Phase, PhaseSet};
pub use policy::{Action, FailMode, FailureReason, Mode};
pub use transaction::{
    BodyState, Client, Header, HttpVersion, ParseTransactionIdError, Request, Transaction,
    TransactionId,
};
