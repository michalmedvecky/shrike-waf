//! What the API needs from the daemon. `shriked` implements [`Backend`];
//! this crate does not depend on it (the daemon depends on this crate, to
//! mount the API), so the interface is in plain types and JSON values.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use shrike_events::EventStore;

use crate::metrics::Encoder;

/// A resource kind (C3 `ResourceKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// `Site`.
    Site,
    /// `Policy`.
    Policy,
    /// `EngineConfig`.
    EngineConfig,
    /// `Exception`.
    Exception,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 4] = [
        Kind::Site,
        Kind::Policy,
        Kind::EngineConfig,
        Kind::Exception,
    ];

    /// The name used in resources, such as `EngineConfig`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Site => "Site",
            Kind::Policy => "Policy",
            Kind::EngineConfig => "EngineConfig",
            Kind::Exception => "Exception",
        }
    }

    /// The path segment under `/v1`, such as `engine-configs`.
    pub const fn segment(self) -> &'static str {
        match self {
            Kind::Site => "sites",
            Kind::Policy => "policies",
            Kind::EngineConfig => "engine-configs",
            Kind::Exception => "exceptions",
        }
    }

    /// The kind named `s`.
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Kind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// A resource as stored: its API form (with `kind` and `origin`) and, for
/// a file-origin resource, its file.
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    /// The API form.
    pub value: Value,
    /// The file it was read from.
    pub file: Option<PathBuf>,
}

/// What a write did to one resource (C3 `Change.operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Created.
    Created,
    /// Replaced with different content.
    Updated,
    /// Deleted.
    Deleted,
    /// A resource of another origin took its place.
    Replaced,
}

/// One changed resource (C3 `Change`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// The kind.
    pub kind: Kind,
    /// The name.
    pub name: String,
    /// What happened.
    pub operation: Operation,
    /// For `replaced`, the origin of the resource now active (`file`,
    /// `api`, `control_plane`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<&'static str>,
}

/// A resource that references another, or one a result names (C3
/// `Referrer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Referrer {
    /// The kind.
    pub kind: Kind,
    /// The name.
    pub name: String,
}

/// The result of every write (C3 `WriteResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteResult {
    /// The active revision after the call.
    pub revision: u64,
    /// Nothing was activated because this was a dry run.
    pub dry_run: bool,
    /// What changed, or would change.
    pub changes: Vec<Change>,
    /// Rollback only (C3 `RollbackResult`): the api resources of the
    /// target revision that stay shadowed by a file or delivered resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<Referrer>>,
}

/// One validation failure (C3 `ValidationError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationError {
    /// JSON Pointer into the request body, or into the resource for
    /// file-origin resources; empty when not tied to one place.
    pub path: String,
    /// What is wrong.
    pub message: String,
    /// The resource's kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// The resource's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The file of a file-origin resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The line in that file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

impl ValidationError {
    /// A failure at `path` with `message`, not tied to a named resource.
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        ValidationError {
            path: path.into(),
            message: message.into(),
            kind: None,
            name: None,
            file: None,
            line: None,
        }
    }
}

/// Why a write was refused; nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// `422 validation-failed`.
    Invalid(Vec<ValidationError>),
    /// `409 read-only`: the resource is defined in a file, or delivered
    /// by the control plane.
    ReadOnly {
        /// Its kind.
        kind: Kind,
        /// Its name.
        name: String,
        /// The file, when known.
        file: Option<String>,
        /// For a delivered resource: the control plane's url and the config
        /// set (C10 "Origins and clashes" rule 1).
        control_plane: Option<(String, String)>,
    },
    /// `404 not-found`, with the detail.
    NotFound(String),
    /// `409 in-use`: other resources reference it.
    InUse {
        /// Its kind.
        kind: Kind,
        /// Its name.
        name: String,
        /// The referrers.
        referrers: Vec<(Kind, String)>,
    },
    /// `412 precondition-failed`: the [`Precondition`] rejected the
    /// current resource, with its reason.
    PreconditionFailed(String),
    /// `500 internal-error`, with the detail.
    Internal(String),
}

/// Decides whether a write may go ahead, given the current resource as
/// `get` returns it (`None` when there is none); `Err` is the reason for a
/// `412`. The backend calls it under the same lock as the write, so the
/// resource cannot change in between (`If-Match`, `If-None-Match`), even
/// when the client has gone away and the write finishes without it.
pub type Precondition = Box<dyn FnOnce(Option<&Value>) -> Result<(), String> + Send>;

/// A registered engine kind (C3 `Engine`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Engine {
    /// The kind.
    pub kind: String,
    /// Its version.
    pub version: String,
}

/// What a label call asks of the configuration (C3 `labelEvent`).
#[derive(Debug, Clone, PartialEq)]
pub struct LabelChange {
    /// The exceptions derived from the event, in the C3 `Exception` shape
    /// (without `origin`); empty when the label creates none.
    pub derived: Vec<Value>,
    /// The exceptions earlier labels of the event created: name and `ETag`
    /// when created.
    pub previous: Vec<(String, String)>,
}

/// What a label call did to the configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelWritten {
    /// The write result (exceptions created, updated or deleted).
    pub result: WriteResult,
    /// The derived exceptions created or replaced, as stored (or as they
    /// would be, for a dry run).
    pub exceptions: Vec<Value>,
    /// Exceptions left unchanged because the operator owns them: earlier
    /// labels' exceptions edited since, and existing exceptions with a
    /// derived exception's name that no label of this event created.
    pub kept: Vec<String>,
    /// The event's new bookkeeping: name and current `ETag` of each
    /// exception this event's labels own or created and the operator
    /// edited since.
    pub owned: Vec<(String, String)>,
}

/// The daemon as the API sees it.
///
/// Methods that change or read the configuration may block (they take the
/// configuration lock, and writes build engines): the server calls them on
/// the blocking thread pool. Implementations must evaluate a write's
/// [`Precondition`] and perform the write under one lock.
pub trait Backend: Send + Sync + 'static {
    /// `GET /v1/status`, in the C3 `Status` shape.
    fn status(&self) -> Value;

    /// `GET /healthz`: `Ok` when the daemon can serve verdicts, else why
    /// not.
    fn ready(&self) -> Result<(), String>;

    /// The engine kinds of this build, ordered by kind.
    fn engines(&self) -> Vec<Engine>;

    /// The JSON Schema of an engine kind's config `spec`.
    fn engine_schema(&self, kind: &str) -> Option<Value>;

    /// The active resources of `kind`, in any order.
    fn list(&self, kind: Kind) -> Vec<Stored>;

    /// One active resource.
    fn get(&self, kind: Kind, name: &str) -> Option<Stored>;

    /// Creates or replaces one api-origin resource from its JSON (whose
    /// `kind` and `name` the server has checked). Returns the result and
    /// the stored form, which is what a following `get` returns (also for
    /// a dry run, as it would be stored).
    fn put(
        &self,
        body: Value,
        dry_run: bool,
        precondition: Precondition,
    ) -> Result<(WriteResult, Value), WriteError>;

    /// Creates or replaces several resources as one change set (`POST
    /// /v1/apply`). Validation paths point into the request body
    /// (`/resources/<i>/...`).
    fn apply(&self, resources: Vec<Value>, dry_run: bool) -> Result<WriteResult, WriteError>;

    /// Deletes one api-origin resource. A missing resource is
    /// `NotFound` before the precondition is asked.
    fn delete(
        &self,
        kind: Kind,
        name: &str,
        dry_run: bool,
        precondition: Precondition,
    ) -> Result<WriteResult, WriteError>;

    /// Re-reads the resource files.
    fn reload(&self, dry_run: bool) -> Result<WriteResult, WriteError>;

    /// Activates the api-origin resources of a kept revision.
    fn rollback(&self, revision: u64, dry_run: bool) -> Result<WriteResult, WriteError>;

    /// The kept revisions, newest first, in the C3 `Revision` shape.
    fn revisions(&self) -> Vec<Value>;

    /// One kept revision, in the C3 `Revision` shape.
    fn revision(&self, revision: u64) -> Option<Value>;

    /// The kept revisions that reference artifact `reference` (C3
    /// `Artifact.revisions`), in increasing order.
    fn artifact_revisions(&self, reference: &str) -> Vec<u64>;

    /// Writes the daemon's metrics that are not in the registry the
    /// server was given (gauges read at scrape time).
    fn metrics(&self, enc: &mut Encoder);

    /// The event store (C7), for the event endpoints; `None` when the
    /// daemon runs without one or it is off (the endpoints then answer
    /// `500`).
    fn events(&self) -> Option<Arc<EventStore>>;

    /// The configuration side of a label call, under the configuration
    /// lock: each exception in `previous` whose current `ETag` (see
    /// [`crate::etag`]) still equals the recorded one is replaced by the
    /// derived exception of the same name or deleted; any other existing
    /// exception with a derived name is kept unchanged; the remaining
    /// derived exceptions are created. All of it is one change set (one
    /// revision, cause `label`).
    fn label_exceptions(
        &self,
        change: LabelChange,
        dry_run: bool,
    ) -> Result<LabelWritten, WriteError>;
}
