//! The configuration manager: change sets, validation, activation and
//! revisions (spec 6.3, 6.5).
//!
//! Every change goes through one path: the new set of resources is
//! validated as a whole (values, references, every engine config builds),
//! the runtime form is built off the request path, a revision is written if
//! anything changed, and then one pointer is swapped. A transaction holds
//! the snapshot it started with, so it runs entirely on the old or entirely
//! on the new configuration (spec 4.1 rule 1). An invalid change set is
//! rejected and the running configuration stays.
//!
//! The methods block (engine builds may read files) and are serialised by
//! one mutex: call them from a thread where blocking is allowed, such as
//! `tokio::task::spawn_blocking`. They are the seam for the local API (W6):
//! `PUT`/`PATCH` map to [`ConfigManager::put`], apply to
//! [`ConfigManager::apply`], `DELETE` to [`ConfigManager::delete`], reload
//! to [`ConfigManager::reload`] and rollback to
//! [`ConfigManager::rollback`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use bytes::Bytes;
use serde_json::Value;
use shrike_core::Engine;
use shrike_core::pipeline::{self, DEFAULT_SITE, EngineEntry, Sites};

use crate::config::read_limited;
use crate::log::format_time;
use crate::registry::Registry;
use crate::resource::{self, CpSource, EngineConfig, Kind, Origin, Resource};
use crate::revision::{Cause, Change, Internal, Name, Operation, Record, Revision, RevisionStore};
use crate::yaml;

/// One validation failure (C3 `ValidationError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// The resource kind, when the failure is in one resource.
    pub kind: Option<Kind>,
    /// The resource name.
    pub name: Option<String>,
    /// A JSON Pointer into the resource (or, for [`ConfigManager::apply`],
    /// into the request body), empty when not tied to one place.
    pub path: String,
    /// What is wrong.
    pub message: String,
    /// For file-origin resources, the file.
    pub file: Option<PathBuf>,
    /// For file-origin resources, the line.
    pub line: Option<usize>,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}", file.display())?;
            if let Some(line) = self.line {
                write!(f, " line {line}")?;
            }
            f.write_str(": ")?;
        }
        if let (Some(kind), Some(name)) = (self.kind, &self.name) {
            write!(f, "{kind} {name:?} ")?;
        }
        if !self.path.is_empty() {
            write!(f, "{}: ", self.path)?;
        }
        f.write_str(&self.message)
    }
}

/// Why a write was refused. Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The change set is invalid (C3 `422 validation-failed`).
    Invalid(Vec<ValidationError>),
    /// The resource comes from a file or the control plane (C3 `409
    /// read-only`).
    ReadOnly {
        /// Its kind.
        kind: Kind,
        /// Its name.
        name: String,
        /// The file it is defined in, when known.
        file: Option<PathBuf>,
        /// For a delivered resource, where it comes from (C10).
        control_plane: Option<CpSource>,
    },
    /// No such resource (C3 `404`).
    NotFound {
        /// Its kind.
        kind: Kind,
        /// Its name.
        name: String,
    },
    /// Other resources reference it (C3 `409 in-use`).
    InUse {
        /// Its kind.
        kind: Kind,
        /// Its name.
        name: String,
        /// The resources that reference it.
        referrers: Vec<(Kind, String)>,
    },
    /// The revision is not kept (C3 `404`).
    RevisionNotKept(u64),
    /// The caller's precondition rejected the current resource (C3 `412`),
    /// with the reason.
    PreconditionFailed(String),
    /// The daemon failed, for example writing the revision (C3 `500`).
    Internal(String),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::Invalid(errors) => {
                let n = errors.len();
                let s = if n == 1 { "" } else { "s" };
                write!(f, "{n} error{s} in the change set; nothing was changed: ")?;
                for (i, e) in errors.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{e}")?;
                }
                Ok(())
            }
            WriteError::ReadOnly {
                kind,
                name,
                control_plane: Some(cp),
                ..
            } => f.write_str(&read_only_detail(*kind, name, cp)),
            WriteError::ReadOnly {
                kind, name, file, ..
            } => {
                write!(f, "{kind} {name:?} is read-only through the API")?;
                if let Some(file) = file {
                    write!(f, ": it is defined in {}", file.display())?;
                }
                Ok(())
            }
            WriteError::NotFound { kind, name } => write!(f, "{kind} {name:?} does not exist"),
            WriteError::InUse {
                kind,
                name,
                referrers,
            } => {
                write!(f, "cannot delete {kind} {name:?}: used by ")?;
                for (i, (k, n)) in referrers.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{k} {n:?}")?;
                }
                Ok(())
            }
            WriteError::RevisionNotKept(n) => write!(f, "revision {n} is not kept"),
            WriteError::PreconditionFailed(m) | WriteError::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for WriteError {}

/// The fixed detail of a local write to a delivered resource (C10 "Origins
/// and clashes" rule 1).
pub fn read_only_detail(kind: Kind, name: &str, cp: &CpSource) -> String {
    format!(
        "{kind} {name:?} is managed by the control plane {} (config set {}): change it there",
        cp.url, cp.config_set
    )
}

/// The result of every write (C3 `WriteResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResult {
    /// The active revision after the call.
    pub revision: u64,
    /// Nothing was activated because this was a dry run.
    pub dry_run: bool,
    /// What changed (or would change).
    pub changes: Vec<Change>,
    /// Rollback only: the api resources of the target revision that stay
    /// shadowed, because a file or delivery defines their names now.
    pub skipped: Vec<(Kind, String)>,
}

/// A resource in a set, with where it came from.
#[derive(Debug, Clone, PartialEq)]
struct Stored {
    resource: Resource,
    origin: Origin,
    /// File and line of a file-origin resource read from disk.
    source: Option<(PathBuf, usize)>,
    /// For a delivered resource, the control plane and config set.
    cp: Option<CpSource>,
    /// For a file-origin or delivered resource, the api-origin resource of
    /// the same kind and name that it shadows. It is active again once no
    /// file or delivery defines that name (#60 R5, C10). Revisions keep it
    /// in their internal state.
    hides: Option<Box<Stored>>,
    /// For a file-origin resource, the delivered resource of the same kind
    /// and name: a clash, which makes the set invalid (C10 "Origins and
    /// clashes" rule 3).
    clash: Option<Box<Stored>>,
}

impl Stored {
    fn api(resource: Resource) -> Stored {
        Stored {
            resource,
            origin: Origin::Api,
            source: None,
            cp: None,
            hides: None,
            clash: None,
        }
    }

    /// A delivered resource.
    fn delivered(resource: Resource, cp: CpSource) -> Stored {
        Stored {
            origin: Origin::ControlPlane,
            cp: Some(cp),
            ..Stored::api(resource)
        }
    }

    /// The API form, with `control_plane` for a delivered resource.
    fn to_json(&self) -> Value {
        self.resource.to_json_with(self.origin, self.cp.as_ref())
    }

    /// Read-only through the API: a file or delivered resource.
    fn read_only(&self) -> Option<WriteError> {
        match self.origin {
            Origin::Api => None,
            _ => Some(WriteError::ReadOnly {
                kind: self.resource.kind(),
                name: self.resource.name().to_owned(),
                file: self.source.as_ref().map(|(f, _)| f.clone()),
                control_plane: self.cp.clone(),
            }),
        }
    }
}

/// What [`ConfigManager::deliver`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivered {
    /// The write; `revision` is the active revision afterwards.
    pub result: WriteResult,
    /// Whether a revision was activated (else nothing changed).
    pub activated: bool,
    /// The api resources the delivered resources shadow now.
    pub replaced: Vec<(Kind, String)>,
}

/// What [`ConfigManager::label`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Labelled {
    /// The write.
    pub result: WriteResult,
    /// The derived exceptions created or replaced, in their API form.
    pub exceptions: Vec<Value>,
    /// The exceptions left unchanged because the operator owns them.
    pub kept: Vec<String>,
    /// The event's new bookkeeping: name and `ETag`.
    pub owned: Vec<(String, String)>,
}

type Key = (Kind, String);
type Set = BTreeMap<Key, Stored>;
/// The runtime form of a set: its sites and its engine instances by config.
type BuiltSet = (Vec<Arc<pipeline::Site>>, HashMap<String, Built>);
/// A set that [`ConfigManager::repair`] made valid: the set, its engine
/// instances and what was left out.
type Repaired = (Set, HashMap<String, Built>, Vec<Dropped>);

/// A built engine instance, reused while its EngineConfig is unchanged.
#[derive(Clone)]
struct Built {
    config: EngineConfig,
    kind: &'static str,
    engine: Arc<dyn Engine>,
}

struct Inner {
    set: Set,
    engines: HashMap<String, Built>,
    revisions: RevisionStore,
    /// The revision of the active set; 0 when none.
    revision: u64,
    /// The built-in defaults ever seeded: never seeded again. Kept in
    /// every revision since the one that first seeded them.
    seeded: BTreeSet<Key>,
}

/// Owns the active configuration and its revisions. See the module docs.
pub struct ConfigManager {
    inner: Mutex<Inner>,
    active: Arc<ArcSwap<Sites>>,
    registry: Registry,
    resources_dir: PathBuf,
    /// The built-in default resources (spec 6.3 rule 5).
    defaults: Vec<Resource>,
    /// Called with the result of every reload that is not a dry run.
    on_reload: OnceLock<ReloadHook>,
}

/// See [`ConfigManager::on_reload`].
type ReloadHook = Box<dyn Fn(&Result<WriteResult, WriteError>) + Send + Sync>;

impl fmt::Debug for ConfigManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigManager")
            .field("revision", &self.active.load().revision())
            .finish_non_exhaustive()
    }
}

impl ConfigManager {
    /// Opens the revisions under `state_dir`, reads `resources_dir` and
    /// activates the configuration (blocking).
    ///
    /// The api-origin resources are those of the newest revision, active
    /// and shadowed; the file resources are read from disk. The built-in
    /// defaults that [`seeds`](Self::seeds) picks are added as api-origin
    /// resources (issues #46, #63 M4). A difference from the newest
    /// revision becomes a new revision with cause `start` (revision 1 on
    /// first start).
    ///
    /// If that set is invalid: without the seeded defaults if that is
    /// valid; else the newest revision unchanged (on first start, the
    /// defaults alone). If the newest revision itself cannot be built (a
    /// rule tightened since it was written, or an engine that cannot be
    /// built now, #170), what fails in it and what depends on that is
    /// left out ([`repair_start`](Self::repair_start)), and the rest
    /// becomes a new revision with cause `start_repair` whose
    /// `source_revision` is the revision repaired, which keeps them. Else
    /// nothing is active and every request is allowed. Every rejection and
    /// every resource left out is logged.
    ///
    /// When the newest revision is a start repair, all of the above works
    /// from the revision it repaired instead ([`base_of`]): what builds
    /// again comes back, with cause `start` once all of it does.
    ///
    /// Fails only if the revisions cannot be read or written.
    pub fn open(
        state_dir: &Path,
        resources_dir: &Path,
        registry: Registry,
        defaults: Vec<Resource>,
    ) -> Result<Self, String> {
        let revisions = RevisionStore::open(state_dir)?;
        let latest = revisions.latest().cloned();
        let base = base_of(&revisions).cloned();
        let seeded = latest.as_ref().map(seeded_of).unwrap_or_default();
        let mgr = ConfigManager {
            inner: Mutex::new(Inner {
                set: Set::new(),
                engines: HashMap::new(),
                revisions,
                revision: 0,
                seeded,
            }),
            active: Arc::new(ArcSwap::from_pointee(Sites::default())),
            registry,
            resources_dir: resources_dir.to_owned(),
            defaults,
            on_reload: OnceLock::new(),
        };
        let mut inner = mgr.lock();
        let files = match read_files(resources_dir) {
            Ok(files) => Some(files),
            Err(errors) => {
                tracing::error!(
                    errors = %join(&errors),
                    "resource files rejected at start; fix them and send SIGHUP"
                );
                None
            }
        };
        // Changes at start are counted against the newest revision; the
        // start works from `base` (#170).
        inner.set = match &latest {
            Some(rec) => snapshot_set(rec)?,
            None => Set::new(),
        };
        let snapshot = match &base {
            Some(rec) if Some(rec) != latest.as_ref() => Some(snapshot_set(rec)?),
            Some(_) => Some(inner.set.clone()),
            None => None,
        };
        let repaired_base = base != latest;
        let api = snapshot.as_ref().map(api_resources).unwrap_or_default();
        // C10: at start, delivered resources come from the revision the
        // start works from.
        let delivered = snapshot
            .as_ref()
            .map(delivered_resources)
            .unwrap_or_default();
        let result = match files.clone() {
            // Unreadable files: keep the newest revision as it is.
            None if snapshot.is_some() => Err(WriteError::Invalid(Vec::new())),
            files => {
                let files = files.unwrap_or_default();
                let defined: Vec<Stored> = api.iter().chain(&delivered).cloned().collect();
                let seeds = mgr.seeds(&mut inner, &defined, &files).unwrap_or_default();
                let keys: Vec<Key> = seeds.iter().map(|s| key_of(&s.resource)).collect();
                let all = api.iter().chain(&seeds).cloned().collect();
                let set = mgr.merge(all, delivered.clone(), files.clone());
                let mut result = mgr.commit(&mut inner, set, Cause::Start, None, &keys, false);
                if let Err(WriteError::Invalid(errors)) = &result
                    && !seeds.is_empty()
                {
                    let set = mgr.merge(api.clone(), delivered.clone(), files);
                    let without = mgr.commit(&mut inner, set, Cause::Start, None, &[], false);
                    if without.is_ok() {
                        tracing::warn!(
                            errors = %join(errors),
                            "built-in default resources not created: the configuration is valid only without them"
                        );
                    }
                    result = without;
                }
                result
            }
        };
        match result {
            Ok(_) if repaired_base => {
                let revision = base.map_or(0, |r| r.public.revision);
                tracing::info!(
                    revision,
                    "the resources that the last start left out of revision {revision} are back"
                );
            }
            Ok(_) => {}
            Err(WriteError::Internal(m)) => return Err(m),
            Err(e) => {
                let errors = match &e {
                    WriteError::Invalid(errors) if !errors.is_empty() => join(errors),
                    WriteError::Invalid(_) => String::new(),
                    e => e.to_string(),
                };
                match snapshot {
                    Some(set) => {
                        let revision = base.map_or(0, |r| r.public.revision);
                        match mgr.build(&set, &inner.engines) {
                            Ok((sites, engines)) if !repaired_base => {
                                if !errors.is_empty() {
                                    tracing::error!(
                                        errors,
                                        revision,
                                        "configuration rejected at start; the newest revision stays active"
                                    );
                                }
                                mgr.activate(&mut inner, set, engines, sites, revision);
                            }
                            // The revision a start repair left resources
                            // out of builds again: it comes back as it is.
                            Ok(_) => {
                                if !errors.is_empty() {
                                    tracing::error!(
                                        errors,
                                        revision,
                                        "configuration rejected at start; revision {revision}, which the last start repaired, becomes active again as it is"
                                    );
                                }
                                if let Err(e) =
                                    mgr.commit(&mut inner, set, Cause::Start, None, &[], false)
                                {
                                    if let WriteError::Internal(m) = e {
                                        return Err(m);
                                    }
                                    fail_open(&mut inner, &e);
                                }
                            }
                            // The revision itself does not build (a rule
                            // tightened by an upgrade, or an engine that
                            // cannot be built now, #170): leave out what
                            // fails and what depends on it.
                            Err(invalid) => {
                                match mgr.repair_start(set, &api, &delivered, files, &inner.engines)
                                {
                                    Ok(((set, engines, dropped), from_files)) => {
                                        if !from_files && !errors.is_empty() {
                                            tracing::error!(
                                                errors,
                                                revision,
                                                "configuration rejected at start; revision {revision} becomes active without the resources below"
                                            );
                                        }
                                        log_dropped(&dropped, revision, &set);
                                        inner.engines = engines;
                                        let cause = Cause::StartRepair;
                                        if let Err(e) = mgr.commit(
                                            &mut inner,
                                            set,
                                            cause,
                                            Some(revision),
                                            &[],
                                            false,
                                        ) {
                                            if let WriteError::Internal(m) = e {
                                                return Err(m);
                                            }
                                            fail_open(&mut inner, &e);
                                        }
                                    }
                                    Err(_) => {
                                        inner.set = Set::new();
                                        tracing::error!(
                                            errors = %join(&invalid),
                                            revision,
                                            "revision cannot be activated; no configuration is active and every request is allowed"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        let seeds = mgr.seeds(&mut inner, &[], &[]).unwrap_or_default();
                        let next = if seeds.is_empty() {
                            "no configuration is active and every request is allowed"
                        } else {
                            "starting with the built-in defaults only"
                        };
                        tracing::error!(errors, "configuration rejected at start; {next}");
                        let keys: Vec<Key> = seeds.iter().map(|s| key_of(&s.resource)).collect();
                        let set = mgr.merge(seeds, Vec::new(), Vec::new());
                        if let Err(e) =
                            mgr.commit(&mut inner, set, Cause::Start, None, &keys, false)
                        {
                            if let WriteError::Internal(m) = e {
                                return Err(m);
                            }
                            tracing::error!(
                                error = %e,
                                "configuration rejected at start; no configuration is active and every request is allowed"
                            );
                        }
                    }
                }
            }
        }
        warn_without_default(&inner.set);
        drop(inner);
        Ok(mgr)
    }

    /// `shriked --check`: validates and builds what [`open`](Self::open)
    /// would activate (the resource files with the api-origin resources of
    /// the newest revision, active and shadowed, and the built-in defaults
    /// that [`seeds`](Self::seeds) picks), without creating or writing
    /// anything. Returns the number of active resources, or every error as
    /// one line each.
    ///
    /// As at start, defaults that cannot be built, or that make the set
    /// invalid, are left out rather than failing the check; that is
    /// printed to stderr as a warning unless a Site `default` exists.
    /// When the newest revision itself is invalid, the errors are what a
    /// start leaves out (#170): the invalid resources and what depends on
    /// them, with a warning that says so.
    pub fn check(
        state_dir: &Path,
        resources_dir: &Path,
        registry: Registry,
        defaults: Vec<Resource>,
    ) -> Result<usize, Vec<String>> {
        let lines = |errors: Vec<ValidationError>| errors.iter().map(ToString::to_string).collect();
        let files = read_files(resources_dir).map_err(lines)?;
        let revisions = RevisionStore::read_only(state_dir).map_err(|e| vec![e])?;
        let latest = revisions.latest().cloned();
        let base = base_of(&revisions).cloned();
        let snapshot = match &base {
            Some(rec) => Some(snapshot_set(rec).map_err(|e| vec![e])?),
            None => None,
        };
        let api = snapshot.as_ref().map(api_resources).unwrap_or_default();
        let delivered = snapshot
            .as_ref()
            .map(delivered_resources)
            .unwrap_or_default();
        let seeded = latest.as_ref().map(seeded_of).unwrap_or_default();
        let mgr = ConfigManager {
            inner: Mutex::new(Inner {
                set: Set::new(),
                engines: HashMap::new(),
                revisions,
                revision: 0,
                seeded,
            }),
            active: Arc::new(ArcSwap::from_pointee(Sites::default())),
            registry,
            resources_dir: resources_dir.to_owned(),
            defaults,
            on_reload: OnceLock::new(),
        };
        let mut inner = mgr.lock();
        let defined: Vec<Stored> = api.iter().chain(&delivered).cloned().collect();
        let has_default_site = defined
            .iter()
            .chain(&files)
            .any(|s| key_of(&s.resource) == (Kind::Site, DEFAULT_SITE.to_owned()));
        let seeds = match mgr.seeds(&mut inner, &defined, &files) {
            Ok(seeds) => seeds,
            Err(errors) => {
                if let Some(e) = errors.first()
                    && !has_default_site
                {
                    eprintln!("shriked: warning: default resources left out: {e}");
                }
                Vec::new()
            }
        };
        let all = api.iter().chain(&seeds).cloned().collect();
        let set = mgr.merge(all, delivered.clone(), files.clone());
        let errors = match mgr.build(&set, &inner.engines) {
            Ok(_) => return Ok(set.len()),
            Err(errors) if !seeds.is_empty() => {
                let set = mgr.merge(api.clone(), delivered.clone(), files.clone());
                match mgr.build(&set, &inner.engines) {
                    Ok(_) => {
                        if let Some(e) = errors.first() {
                            eprintln!("shriked: warning: default resources left out: {e}");
                        }
                        return Ok(set.len());
                    }
                    Err(errors) => errors,
                }
            }
            Err(errors) => errors,
        };
        // As at start (#170): when the revision the start works from does
        // not build, list what a start leaves out. An error, so that the
        // operator sees it before a restart, unless the newest revision is
        // that repair already (then a warning: nothing changes).
        let Some((snapshot, rec)) = snapshot.zip(base) else {
            return Err(lines(errors));
        };
        if mgr.build(&snapshot, &inner.engines).is_ok() {
            // The revision builds, so the errors come from the resource
            // files on disk: a start or reload refuses them, and so does
            // the check (ExecReload runs it before every reload).
            return Err(lines(errors));
        }
        let Ok(((set, _, dropped), _)) =
            mgr.repair_start(snapshot, &api, &delivered, Some(files), &inner.engines)
        else {
            return Err(lines(errors));
        };
        let n = rec.public.revision;
        let left_out = dropped.iter().flat_map(Dropped::lines);
        let newest = latest.as_ref().map(snapshot_set).transpose();
        if latest.as_ref() != Some(&rec)
            && let Ok(Some(newest)) = newest
            && diff(&newest, &set).is_empty()
        {
            for line in left_out {
                eprintln!("shriked: warning: left out of revision {n} at the last start: {line}");
            }
            return Ok(set.len());
        }
        eprintln!(
            "shriked: warning: revision {n} cannot be built; a start leaves out the resources below and activates the rest as a new revision (cause start_repair)"
        );
        Err(left_out.collect())
    }

    /// The built-in defaults to add at start to a configuration of `api`
    /// (active and shadowed) and `files` resources (#63 M4, C3). The one
    /// place the rule lives:
    ///
    /// 1. A default is a candidate if its kind and name were never seeded
    ///    (recorded in the revision that created it) and no resource, file
    ///    or api, has them. So each default is created at most once; after
    ///    that it is an ordinary api-origin resource that a delete or a
    ///    rollback removes for good.
    /// 2. Candidates whose references resolve to neither a resource nor
    ///    another candidate are dropped (for example Policy `default` when
    ///    EngineConfig `ml-default` was created and later deleted).
    /// 3. If the defaults cannot be built together in this daemon
    ///    (no `ml` engine, model missing), none is seeded: logged `warn`,
    ///    or `info` when a Site `default` exists anyway. Their engines are
    ///    otherwise kept for the commit to reuse.
    ///
    /// The caller commits the result; if that set is invalid it goes on
    /// without the seeds and logs why. `Err` is case 3, with the errors
    /// (already logged), for `--check` to print.
    fn seeds(
        &self,
        inner: &mut Inner,
        api: &[Stored],
        files: &[Stored],
    ) -> Result<Vec<Stored>, Vec<ValidationError>> {
        let defined: BTreeSet<Key> = api
            .iter()
            .chain(files)
            .map(|s| key_of(&s.resource))
            .collect();
        let mut seeds: Vec<&Resource> = self
            .defaults
            .iter()
            .filter(|d| {
                let key = key_of(d);
                !inner.seeded.contains(&key) && !defined.contains(&key)
            })
            .collect();
        loop {
            let names: BTreeSet<Key> = defined
                .iter()
                .cloned()
                .chain(seeds.iter().map(|d| key_of(d)))
                .collect();
            let before = seeds.len();
            seeds.retain(|d| {
                let missing = d
                    .references()
                    .into_iter()
                    .find(|(k, n, _)| !names.contains(&(*k, (*n).to_owned())));
                if let Some((kind, name, _)) = &missing {
                    tracing::info!(
                        kind = d.kind().as_str(),
                        name = d.name(),
                        "built-in default not created: {kind} {name:?} does not exist"
                    );
                }
                missing.is_none()
            });
            if seeds.len() == before {
                break;
            }
        }
        if seeds.is_empty() {
            return Ok(Vec::new());
        }
        let all: Set = self
            .defaults
            .iter()
            .map(|d| (key_of(d), Stored::api(d.clone())))
            .collect();
        match self.build(&all, &HashMap::new()) {
            Ok((_, engines)) => {
                inner.engines = engines;
                Ok(seeds.into_iter().cloned().map(Stored::api).collect())
            }
            Err(errors) => {
                let msg = "the built-in default resources cannot be built in this daemon, so they are not created";
                if defined.contains(&(Kind::Site, DEFAULT_SITE.to_owned())) {
                    tracing::info!(errors = %join(&errors), "{msg}");
                } else {
                    tracing::warn!(errors = %join(&errors), "{msg}");
                }
                Err(errors)
            }
        }
    }

    /// `set` without its invalid api-origin resources and, transitively,
    /// the resources that reference one of them, with its engines built
    /// and what was left out (#170). This is how a start survives a newest
    /// revision that a tightened rule made invalid, or whose engine cannot
    /// be built now. `Err` with the errors when one is not about an
    /// api-origin resource (an invalid file resource, for example): files
    /// keep their own rule.
    fn repair(
        &self,
        mut set: Set,
        cache: &HashMap<String, Built>,
    ) -> Result<Repaired, Vec<ValidationError>> {
        let mut dropped = Vec::new();
        loop {
            let Failed { errors, unbuilt } = match self.build_set(&set, cache) {
                Ok((_, engines)) => return Ok((set, engines, dropped)),
                Err(failed) => failed,
            };
            // Per resource: its errors, and whether all came from building
            // its engine (possibly transient).
            let mut invalid: BTreeMap<Key, (Vec<ValidationError>, bool, Origin)> = BTreeMap::new();
            for (i, e) in errors.iter().enumerate() {
                let (Some(kind), Some(name)) = (e.kind, &e.name) else {
                    return Err(errors);
                };
                let key = (kind, name.clone());
                // Files keep their own rule; api and delivered resources
                // are left out.
                let Some(origin) = set
                    .get(&key)
                    .map(|s| s.origin)
                    .filter(|o| *o != Origin::File)
                else {
                    return Err(errors);
                };
                let entry = invalid
                    .entry(key)
                    .or_insert_with(|| (Vec::new(), true, origin));
                entry.0.push(e.clone());
                entry.1 &= unbuilt.contains(&i);
            }
            let mut gone = Vec::new();
            for (key, (errors, transient, origin)) in invalid {
                set.remove(&key);
                dropped.push(Dropped {
                    key: key.clone(),
                    origin,
                    reason: if transient {
                        Reason::Unbuilt(errors)
                    } else {
                        Reason::Invalid(errors)
                    },
                });
                gone.push(key);
            }
            drop_dependents(&mut set, gone, &mut dropped);
        }
    }

    /// What a start activates when `snapshot`, the revision it works from,
    /// cannot be built (#170). What to leave out is found in `snapshot`;
    /// those api-origin resources are then left out of `api` joined with
    /// `files` (with what references them there), so that the files on
    /// disk apply. If that set does not build (a file changed in a way
    /// that breaks it, for example), `snapshot` repaired as it is: a file
    /// change never makes an api-origin resource left out. The `bool` says
    /// which: `true` for the files on disk. `Err` when `snapshot` cannot
    /// be repaired.
    fn repair_start(
        &self,
        snapshot: Set,
        api: &[Stored],
        delivered: &[Stored],
        files: Option<Vec<Stored>>,
        cache: &HashMap<String, Built>,
    ) -> Result<(Repaired, bool), Vec<ValidationError>> {
        let (repaired, engines, dropped) = self.repair(snapshot, cache)?;
        if let Some(files) = files {
            let gone: BTreeSet<Key> = dropped
                .iter()
                .filter(|d| d.origin != Origin::File && !matches!(d.reason, Reason::Shadowed))
                .map(|d| d.key.clone())
                .collect();
            let keep = |list: &[Stored]| -> Vec<Stored> {
                list.iter()
                    .filter(|s| !gone.contains(&key_of(&s.resource)))
                    .cloned()
                    .collect()
            };
            let mut set = self.merge(keep(api), keep(delivered), files);
            let mut left_out: Vec<Dropped> = dropped
                .iter()
                .filter(|d| gone.contains(&d.key) && d.origin != Origin::File)
                .cloned()
                .collect();
            let missing: Vec<Key> = gone
                .iter()
                .filter(|k| !set.contains_key(*k))
                .cloned()
                .collect();
            drop_dependents(&mut set, missing, &mut left_out);
            if let Ok((_, built)) = self.build(&set, &engines) {
                return Ok(((set, built, left_out), true));
            }
        }
        Ok(((repaired, engines, dropped), false))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The pointer the request path reads: the active sites, which carry
    /// their revision (0 when nothing is active).
    pub fn active(&self) -> Arc<ArcSwap<Sites>> {
        Arc::clone(&self.active)
    }

    /// The active revision number; 0 when none is active.
    pub fn revision(&self) -> u64 {
        self.active.load().revision()
    }

    /// How many Sites the active configuration has.
    pub fn sites(&self) -> usize {
        site_count(&self.lock().set)
    }

    /// The engine kinds of this build.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Re-reads `resources_dir` (`SIGHUP`, `POST /v1/reload`).
    ///
    /// When the newest revision is a start repair, the api-origin
    /// resources of the revision it repaired are tried first: if they
    /// build again with the files, all of them are back (#170).
    pub fn reload(&self, dry_run: bool) -> Result<WriteResult, WriteError> {
        let mut inner = self.lock();
        let result = read_files(&self.resources_dir)
            .map_err(WriteError::Invalid)
            .and_then(|files| {
                if let Some(r) = self.heal(&mut inner, &files, dry_run) {
                    return r;
                }
                let set = self.merge(
                    api_resources(&inner.set),
                    delivered_resources(&inner.set),
                    files,
                );
                self.commit(&mut inner, set, Cause::Reload, None, &[], dry_run)
            });
        // Under the lock, so that concurrent reloads report in order.
        if !dry_run && let Some(hook) = self.on_reload.get() {
            hook(&result);
        }
        result
    }

    /// For [`reload`](Self::reload): when the newest revision is a start
    /// repair, commits the api-origin resources of the revision it
    /// repaired with `files`. `None` when there is none or that does not
    /// build (logged); then the reload goes on as usual.
    fn heal(
        &self,
        inner: &mut Inner,
        files: &[Stored],
        dry_run: bool,
    ) -> Option<Result<WriteResult, WriteError>> {
        let base = base_of(&inner.revisions)?;
        if Some(base) == inner.revisions.latest() {
            return None;
        }
        let revision = base.public.revision;
        let (api, delivered) = match snapshot_set(base) {
            Ok(set) => (api_resources(&set), delivered_resources(&set)),
            Err(m) => return Some(Err(WriteError::Internal(m))),
        };
        let set = self.merge(api, delivered, files.to_vec());
        match self.commit(inner, set, Cause::Reload, None, &[], dry_run) {
            Err(WriteError::Invalid(errors)) => {
                tracing::warn!(
                    errors = %join(&errors),
                    revision,
                    "the resources that the last start left out of revision {revision} still cannot be activated; the reload goes on without them"
                );
                None
            }
            Ok(r) if !dry_run => {
                tracing::info!(
                    revision,
                    "the resources that the last start left out of revision {revision} are back"
                );
                Some(Ok(r))
            }
            r => Some(r),
        }
    }

    /// Sets `hook` to be called with the result of every reload that is
    /// not a dry run, whether `SIGHUP` or `POST /v1/reload` asked for it
    /// (the daemon sets the systemd status line from it, #172). It runs
    /// under the configuration lock and must be quick. Only the first hook
    /// set is kept; returns `false` for a later one.
    ///
    /// Other writes do not call it: they do not re-read the files, so they
    /// change nothing about why a reload was rejected.
    pub fn on_reload(
        &self,
        hook: impl Fn(&Result<WriteResult, WriteError>) + Send + Sync + 'static,
    ) -> bool {
        self.on_reload.set(Box::new(hook)).is_ok()
    }

    /// Creates or replaces one api-origin resource (`PUT`, `PATCH`).
    pub fn put(&self, resource: Resource, dry_run: bool) -> Result<WriteResult, WriteError> {
        self.put_if(resource, dry_run, |_| Ok(()))
    }

    /// [`put`](Self::put) if `check` accepts the current resource of that
    /// kind and name (its JSON as `get` returns it, `None` when there is
    /// none). `check` runs under the configuration lock, so nothing can
    /// change the resource between the check and the write
    /// (`If-Match`, `If-None-Match`); its `Err` is the reason for
    /// [`WriteError::PreconditionFailed`].
    pub fn put_if(
        &self,
        resource: Resource,
        dry_run: bool,
        check: impl FnOnce(Option<Value>) -> Result<(), String>,
    ) -> Result<WriteResult, WriteError> {
        let key = (resource.kind(), resource.name().to_owned());
        self.write(vec![resource], Cause::Write, dry_run, false, |set| {
            check(set.get(&key).map(Stored::to_json)).map_err(WriteError::PreconditionFailed)
        })
    }

    /// Creates or replaces several api-origin resources as one change set
    /// (`POST /v1/apply`, labelling with `Cause::Label`). Validation paths
    /// point into the request body (`/resources/<i>/...`).
    pub fn apply(
        &self,
        resources: Vec<Resource>,
        cause: Cause,
        dry_run: bool,
    ) -> Result<WriteResult, WriteError> {
        self.write(resources, cause, dry_run, true, |_| Ok(()))
    }

    fn write(
        &self,
        resources: Vec<Resource>,
        cause: Cause,
        dry_run: bool,
        body_paths: bool,
        check: impl FnOnce(&Set) -> Result<(), WriteError>,
    ) -> Result<WriteResult, WriteError> {
        let mut inner = self.lock();
        check(&inner.set)?;
        let mut set = inner.set.clone();
        let mut keys: Vec<Key> = Vec::with_capacity(resources.len());
        let mut dup = Vec::new();
        for (i, resource) in resources.into_iter().enumerate() {
            let key = (resource.kind(), resource.name().to_owned());
            if keys.contains(&key) {
                dup.push(ValidationError {
                    kind: Some(key.0),
                    name: Some(key.1.clone()),
                    path: format!("/resources/{i}"),
                    message: "the same kind and name appear twice in one change set".into(),
                    file: None,
                    line: None,
                });
            }
            if let Some(e) = set.get(&key).and_then(Stored::read_only) {
                return Err(e);
            }
            keys.push(key.clone());
            set.insert(key, Stored::api(resource));
        }
        if !dup.is_empty() {
            return Err(WriteError::Invalid(dup));
        }
        let result = self.commit(&mut inner, set, cause, None, &[], dry_run);
        match result {
            Err(WriteError::Invalid(mut errors)) if body_paths => {
                for e in &mut errors {
                    if let (Some(kind), Some(name)) = (e.kind, &e.name)
                        && let Some(i) = keys.iter().position(|k| k.0 == kind && k.1 == *name)
                    {
                        e.path = format!("/resources/{i}{}", e.path);
                    }
                }
                Err(WriteError::Invalid(errors))
            }
            other => other,
        }
    }

    /// The configuration side of labelling an event (C3 `labelEvent`), as
    /// one change set with cause `label`, under the configuration lock:
    ///
    /// - each exception in `previous` (name and `ETag` when an earlier label
    ///   created it) whose `ETag` is unchanged is replaced by the derived
    ///   exception of that name, or deleted when there is none;
    /// - one that changed since is kept, and stays in the bookkeeping with
    ///   its recorded `ETag`;
    /// - a derived exception whose name another existing exception has is
    ///   not created (that one is kept);
    /// - the other derived exceptions are created.
    ///
    /// `etag` computes a resource's `ETag` from its API form.
    pub fn label(
        &self,
        derived: Vec<Resource>,
        previous: &[(String, String)],
        etag: impl Fn(&Value) -> String,
        dry_run: bool,
    ) -> Result<Labelled, WriteError> {
        let mut inner = self.lock();
        let mut set = inner.set.clone();
        let mut kept = Vec::new();
        let mut owned = Vec::new();
        for (name, tag) in previous {
            let key = (Kind::Exception, name.clone());
            match inner.set.get(&key) {
                // Deleted by the operator since: forgotten.
                None => {}
                Some(s)
                    if s.origin == Origin::Api && etag(&s.resource.to_json(s.origin)) == *tag =>
                {
                    set.remove(&key);
                }
                Some(_) => {
                    kept.push(name.clone());
                    owned.push((name.clone(), tag.clone()));
                }
            }
        }
        let mut exceptions = Vec::new();
        let mut missing = Vec::new();
        for resource in derived {
            let key = (resource.kind(), resource.name().to_owned());
            if kept.contains(&key.1) || exceptions.iter().any(|(k, _)| *k == key) {
                continue;
            }
            if set.contains_key(&key) {
                kept.push(key.1);
                continue;
            }
            // The event names the site and configs it ran under; one renamed
            // or deleted since cannot be scoped to, so say which.
            for (kind, name, path) in resource.references() {
                if !set.contains_key(&(kind, name.to_owned())) {
                    missing.push(ValidationError {
                        kind: Some(Kind::Exception),
                        name: Some(key.1.clone()),
                        path,
                        message: format!(
                            "the event ran under {} {name:?}, which no longer exists, so no exception can be scoped to it; label without create_exception, or write the exception by hand",
                            kind.as_str()
                        ),
                        file: None,
                        line: None,
                    });
                }
            }
            let json = resource.to_json(Origin::Api);
            owned.push((key.1.clone(), etag(&json)));
            set.insert(key.clone(), Stored::api(resource));
            exceptions.push((key, json));
        }
        if !missing.is_empty() {
            return Err(WriteError::Invalid(missing));
        }
        let result = self.commit(&mut inner, set, Cause::Label, None, &[], dry_run)?;
        Ok(Labelled {
            result,
            exceptions: exceptions.into_iter().map(|(_, v)| v).collect(),
            kept,
            owned,
        })
    }

    /// Deletes one api-origin resource (`DELETE`).
    pub fn delete(&self, kind: Kind, name: &str, dry_run: bool) -> Result<WriteResult, WriteError> {
        self.delete_if(kind, name, dry_run, |_| Ok(()))
    }

    /// [`delete`](Self::delete) if `check` accepts the current resource,
    /// under the configuration lock (see [`put_if`](Self::put_if)).
    pub fn delete_if(
        &self,
        kind: Kind,
        name: &str,
        dry_run: bool,
        check: impl FnOnce(Value) -> Result<(), String>,
    ) -> Result<WriteResult, WriteError> {
        let mut inner = self.lock();
        let key = (kind, name.to_owned());
        let Some(stored) = inner.set.get(&key) else {
            return Err(WriteError::NotFound {
                kind,
                name: name.into(),
            });
        };
        check(stored.to_json()).map_err(WriteError::PreconditionFailed)?;
        if let Some(e) = stored.read_only() {
            return Err(e);
        }
        let referrers: Vec<(Kind, String)> = inner
            .set
            .values()
            .filter(|s| {
                s.resource
                    .references()
                    .iter()
                    .any(|(k, n, _)| *k == kind && *n == name)
            })
            .map(|s| (s.resource.kind(), s.resource.name().to_owned()))
            .collect();
        if !referrers.is_empty() {
            return Err(WriteError::InUse {
                kind,
                name: name.into(),
                referrers,
            });
        }
        let mut set = inner.set.clone();
        set.remove(&key);
        self.commit(&mut inner, set, Cause::Write, None, &[], dry_run)
    }

    /// Activates the api-origin resources of revision `n`, active and
    /// shadowed, as a new revision; file-origin and delivered resources
    /// stay as they are now and shadow those of their names, which are
    /// listed in `skipped` and logged at `info` (C10 "Origins and clashes"
    /// rule 4). The seeded defaults stay recorded, so a default the
    /// rollback removes is not seeded again.
    pub fn rollback(&self, n: u64, dry_run: bool) -> Result<WriteResult, WriteError> {
        let mut inner = self.lock();
        let rec = inner
            .revisions
            .get(n)
            .ok_or(WriteError::RevisionNotKept(n))?;
        let mut api: Vec<Stored> = rec
            .public
            .snapshot()
            .map_err(WriteError::Internal)?
            .into_iter()
            .filter(|(_, o, _)| *o == Origin::Api)
            .map(|(resource, _, _)| Stored::api(resource))
            .collect();
        api.extend(
            rec.internal
                .shadowed()
                .map_err(WriteError::Internal)?
                .into_iter()
                .map(Stored::api),
        );
        let targets: Vec<Key> = api.iter().map(|s| key_of(&s.resource)).collect();
        let set = self.merge(
            api,
            delivered_resources(&inner.set),
            file_resources(&inner.set),
        );
        let skipped: Vec<Key> = targets
            .into_iter()
            .filter(|k| set.get(k).is_some_and(|s| s.origin != Origin::Api))
            .collect();
        let mut result = self.commit(&mut inner, set, Cause::Rollback, Some(n), &[], dry_run)?;
        if !dry_run {
            for (kind, name) in &skipped {
                let by =
                    inner
                        .set
                        .get(&(*kind, name.clone()))
                        .map_or("a file", |s| match s.origin {
                            Origin::ControlPlane => "the control plane",
                            _ => "a file",
                        });
                tracing::info!(
                    kind = kind.as_str(),
                    name = name.as_str(),
                    revision = n,
                    "rollback: the API resource stays shadowed, because {by} defines its name now"
                );
            }
        }
        result.skipped = skipped;
        Ok(result)
    }

    /// Activates a bundle delivered by the control plane (C10
    /// "Configuration delivery" rule 3): `resources` replace every
    /// delivered resource as one change set, validated with the file and
    /// api resources, activated as one revision with cause `delivery`. A
    /// delivered name shadows an api resource (Origins rule 2); one that a
    /// file defines is rejected (rule 3). Validation paths point into the
    /// bundle (`/resources/<i>/resource/...`); a failure in a resource
    /// outside the bundle (one that references a resource the delivery
    /// removes, rule 5) has an empty path and names the resource.
    ///
    /// `after` runs under the configuration lock once the revision is
    /// active or nothing changed (it writes `delivery.json`, so that no
    /// later delivery's state can come before this one's); its error is
    /// logged, the revision stays.
    pub fn deliver(
        &self,
        resources: Vec<(Resource, CpSource)>,
        after: impl FnOnce(&Delivered) -> Result<(), String>,
    ) -> Result<Delivered, WriteError> {
        let mut inner = self.lock();
        let mut keys: Vec<Key> = Vec::with_capacity(resources.len());
        let mut dup = Vec::new();
        let mut delivered = Vec::with_capacity(resources.len());
        for (i, (resource, cp)) in resources.into_iter().enumerate() {
            let key = key_of(&resource);
            if keys.contains(&key) {
                dup.push(ValidationError {
                    kind: Some(key.0),
                    name: Some(key.1.clone()),
                    path: format!("/resources/{i}/resource"),
                    message: "the same kind and name appear twice in the bundle".into(),
                    file: None,
                    line: None,
                });
            }
            keys.push(key);
            delivered.push(Stored::delivered(resource, cp));
        }
        if !dup.is_empty() {
            return Err(WriteError::Invalid(dup));
        }
        let before = inner.revision;
        let set = self.merge(
            api_resources(&inner.set),
            delivered,
            file_resources(&inner.set),
        );
        let result = match self.commit(&mut inner, set, Cause::Delivery, None, &[], false) {
            Ok(r) => r,
            Err(WriteError::Invalid(mut errors)) => {
                for e in &mut errors {
                    let at = match (e.kind, &e.name) {
                        (Some(kind), Some(name)) => {
                            keys.iter().position(|k| k.0 == kind && k.1 == *name)
                        }
                        _ => None,
                    };
                    match at {
                        Some(i) => e.path = format!("/resources/{i}/resource{}", e.path),
                        None => {
                            if !e.path.is_empty() {
                                e.message = format!("{}: {}", e.path, e.message);
                            }
                            e.message = format!("not in the bundle: {}", e.message);
                            e.path = String::new();
                        }
                    }
                }
                return Err(WriteError::Invalid(errors));
            }
            Err(e) => return Err(e),
        };
        let replaced: Vec<Key> = inner
            .set
            .iter()
            .filter(|(_, s)| s.origin == Origin::ControlPlane && s.hides.is_some())
            .map(|(k, _)| k.clone())
            .collect();
        for c in &result.changes {
            if c.operation == Operation::Replaced {
                let to = if c.origin == Some(Origin::Api) {
                    "the API resource is active again: no delivery defines its name now"
                } else {
                    "a delivered resource takes the place of the API resource, which is kept and comes back when no delivery defines its name"
                };
                tracing::info!(kind = c.kind.as_str(), name = c.name.as_str(), "{to}");
            }
        }
        let done = Delivered {
            activated: result.revision != before,
            result,
            replaced,
        };
        if let Err(e) = after(&done) {
            tracing::error!(
                error = e.as_str(),
                revision = done.result.revision,
                "delivery activated, but its state could not be recorded; the control plane offers it again and gets unchanged"
            );
        }
        Ok(done)
    }

    /// Detaches from the control plane (C10 "Unassigned, unreachable,
    /// detached" rule 2): run at start when the `control_plane` block is
    /// absent. The active delivered resources become api resources in one
    /// revision with cause `detach`, logged at `warn`. An api resource that
    /// a delivered one shadowed is replaced by it (earlier revisions keep
    /// it). Without delivered resources nothing changes (`Ok(None)`).
    ///
    /// When the newest revision is a start repair (#170), the delivered
    /// resources it left out are not adopted, and once the detach is the
    /// newest revision no start tries them again: they are named in the
    /// `warn` line with the revision that keeps them. A rollback does not
    /// bring them back (it restores api resources only); they come back
    /// when created again through the API, or with a delivery after
    /// re-attaching.
    pub fn detach(&self) -> Result<Option<WriteResult>, WriteError> {
        let mut inner = self.lock();
        let delivered = delivered_resources(&inner.set);
        if delivered.is_empty() {
            return Ok(None);
        }
        let adopted: BTreeSet<Key> = delivered.iter().map(|s| key_of(&s.resource)).collect();
        let left_out =
            left_out_delivered(&inner.revisions, &adopted).map_err(WriteError::Internal)?;
        let replaced = inner
            .set
            .values()
            .filter(|s| s.origin == Origin::ControlPlane && s.hides.is_some())
            .count();
        let api = api_resources(&inner.set)
            .into_iter()
            .filter(|s| !adopted.contains(&key_of(&s.resource)))
            .chain(delivered.into_iter().map(|d| Stored::api(d.resource)))
            .collect();
        let set = self.merge(api, Vec::new(), file_resources(&inner.set));
        let result = self.commit(&mut inner, set, Cause::Detach, None, &[], false)?;
        tracing::warn!(
            revision = result.revision,
            adopted = adopted.len(),
            replaced,
            "no control_plane block: the delivered resources are adopted as API resources, replacing the API resources they shadowed (earlier revisions keep them); a control plane delivery shadows them again after re-attaching"
        );
        if let Some((source, left_out)) = left_out {
            let left_out: Vec<String> = left_out
                .iter()
                .map(|(kind, name)| format!("{kind} {name}"))
                .collect();
            tracing::warn!(
                revision = result.revision,
                source_revision = source,
                left_out = %left_out.join(", "),
                "no control_plane block: delivered resources that the last start left out of revision {source} are not adopted, and no later start tries them again; revision {source} keeps them (GET /v1/revisions/{source}); create them again through the API, or re-attach for a delivery"
            );
        }
        Ok(Some(result))
    }

    /// `shriked --check` without a `control_plane` block: the number of
    /// delivered resources that a start adopts ([`detach`](Self::detach)),
    /// read from the revision the start works from.
    pub fn delivered_at_start(state_dir: &Path) -> Result<usize, String> {
        let revisions = RevisionStore::read_only(state_dir)?;
        match base_of(&revisions) {
            Some(rec) => Ok(delivered_resources(&snapshot_set(rec)?).len()),
            None => Ok(0),
        }
    }

    /// The engine instances of the active configuration that a policy
    /// uses, by config name: config, engine kind, instance (for
    /// `GET /v1/status` and `shrike_engine_health`).
    pub fn engines(&self) -> Vec<(String, &'static str, Arc<dyn Engine>)> {
        let inner = self.lock();
        let mut used: Vec<&str> = inner
            .set
            .values()
            .filter_map(|s| match &s.resource {
                Resource::Policy(p) => Some(p.engines.iter().map(|e| e.config.as_str())),
                _ => None,
            })
            .flatten()
            .collect();
        used.sort_unstable();
        used.dedup();
        used.into_iter()
            .filter_map(|c| {
                inner
                    .engines
                    .get(c)
                    .map(|b| (c.to_owned(), b.kind, Arc::clone(&b.engine)))
            })
            .collect()
    }

    /// The kinds and names of the active delivered resources.
    pub fn delivered(&self) -> Vec<(Kind, String)> {
        self.lock()
            .set
            .iter()
            .filter(|(_, s)| s.origin == Origin::ControlPlane)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The kept revisions, newest first.
    pub fn revisions(&self) -> Vec<Revision> {
        self.lock().revisions.list().cloned().collect()
    }

    /// Revision `n`, if kept, as the API serves it.
    pub fn get_revision(&self, n: u64) -> Option<Revision> {
        self.lock().revisions.get(n).map(|r| r.public.clone())
    }

    /// The active resources of `kind`, by name, in their API form, with the
    /// file a file-origin resource was read from.
    pub fn list(&self, kind: Kind) -> Vec<(Value, Option<PathBuf>)> {
        self.lock()
            .set
            .values()
            .filter(|s| s.resource.kind() == kind)
            .map(|s| (s.to_json(), s.source.as_ref().map(|(f, _)| f.clone())))
            .collect()
    }

    /// One active resource in its API form.
    pub fn get(&self, kind: Kind, name: &str) -> Option<(Value, Option<PathBuf>)> {
        self.lock()
            .set
            .get(&(kind, name.to_owned()))
            .map(|s| (s.to_json(), s.source.as_ref().map(|(f, _)| f.clone())))
    }

    /// Joins api-origin, delivered and file-origin resources. Names are
    /// unique per kind across origins. A delivered or file resource
    /// shadows the api-origin resource of its name, which is kept (#60 R5,
    /// C10 "Origins and clashes" rule 2): for a file that is spec 6.3 rule
    /// 2; shadowing a built-in default is the way to customise it in a
    /// file, so that logs `info`, any other file clash logs `error` (a
    /// delivery logs when it activates, [`deliver`](Self::deliver)). A
    /// file resource with a delivered name is a clash (rule 3): it is
    /// marked, and [`build`](Self::build) rejects the set.
    fn merge(&self, api: Vec<Stored>, delivered: Vec<Stored>, files: Vec<Stored>) -> Set {
        let mut set: Set = api.into_iter().map(|s| (key_of(&s.resource), s)).collect();
        for mut d in delivered {
            let key = key_of(&d.resource);
            d.hides = set.remove(&key).map(Box::new);
            d.clash = None;
            set.insert(key, d);
        }
        for mut f in files {
            let key = key_of(&f.resource);
            if set
                .get(&key)
                .is_some_and(|s| s.origin == Origin::ControlPlane)
                && let Some(mut d) = set.remove(&key)
            {
                f.hides = d.hides.take();
                f.clash = Some(Box::new(d));
                set.insert(key, f);
                continue;
            }
            if let Some(api) = set.remove(&key) {
                let file = f
                    .source
                    .as_ref()
                    .map(|(p, _)| p.display().to_string())
                    .unwrap_or_default();
                if self.defaults.iter().any(|d| key_of(d) == key) {
                    tracing::info!(
                        kind = key.0.as_str(),
                        name = key.1.as_str(),
                        file,
                        "a file resource replaces the built-in default; the default comes back when no file defines it"
                    );
                } else {
                    tracing::error!(
                        kind = key.0.as_str(),
                        name = key.1.as_str(),
                        file,
                        "resource is defined both in a file and through the API; the file wins, and the API resource comes back when no file defines it"
                    );
                }
                f.hides = Some(Box::new(api));
            }
            set.insert(key, f);
        }
        set
    }

    /// The one path every change takes: validate and build, then (unless
    /// `dry_run`) write a revision if anything changed and swap the
    /// pointer. `seeds` are the built-in defaults this change creates, to
    /// record. A change of the shadowed resources alone also writes a
    /// revision (with no changes), so that every revision is a complete
    /// snapshot. At start (`Cause::Start`, `Cause::StartRepair`) the set
    /// is activated even without changes.
    fn commit(
        &self,
        inner: &mut Inner,
        set: Set,
        cause: Cause,
        source_revision: Option<u64>,
        seeds: &[Key],
        dry_run: bool,
    ) -> Result<WriteResult, WriteError> {
        let (sites, engines) = self.build(&set, &inner.engines).map_err(|mut errors| {
            mark_unshadowed(&inner.set, &set, &mut errors);
            WriteError::Invalid(errors)
        })?;
        let changes = diff(&inner.set, &set);
        let current = inner.revision;
        if dry_run {
            return Ok(WriteResult {
                revision: current,
                dry_run,
                changes,
                skipped: Vec::new(),
            });
        }
        let mut seeded = inner.seeded.clone();
        seeded.extend(seeds.iter().cloned());
        let shadowed = hidden(&set);
        if changes.is_empty() && shadowed == hidden(&inner.set) && seeded == inner.seeded {
            if matches!(cause, Cause::Start | Cause::StartRepair) {
                let revision = inner.revisions.latest().map_or(0, |r| r.public.revision);
                self.activate(inner, set, engines, sites, revision);
            } else {
                // Only file positions may differ; the sites are the same.
                inner.set = set;
            }
            return Ok(WriteResult {
                revision: inner.revision,
                dry_run,
                changes,
                skipped: Vec::new(),
            });
        }
        let number = inner
            .revisions
            .latest()
            .map_or(1, |r| r.public.revision + 1);
        let rec = Record {
            public: Revision {
                revision: number,
                time: format_time(SystemTime::now()),
                cause,
                source_revision,
                changes: changes.clone(),
                resources: set.values().map(Stored::to_json).collect(),
            },
            internal: Internal {
                shadowed: shadowed.iter().map(|r| r.to_json(Origin::Api)).collect(),
                seeded_defaults: seeded
                    .iter()
                    .map(|(kind, name)| Name {
                        kind: *kind,
                        name: name.clone(),
                    })
                    .collect(),
            },
        };
        inner.revisions.push(rec).map_err(WriteError::Internal)?;
        inner.seeded = seeded;
        self.activate(inner, set, engines, sites, number);
        tracing::info!(
            revision = number,
            cause = cause_name(cause),
            changes = changes.len(),
            sites = site_count(&inner.set),
            "configuration activated"
        );
        // At start, `open` warns once the configuration is settled.
        if !matches!(cause, Cause::Start | Cause::StartRepair) {
            warn_without_default(&inner.set);
        }
        Ok(WriteResult {
            revision: number,
            dry_run,
            changes,
            skipped: Vec::new(),
        })
    }

    fn activate(
        &self,
        inner: &mut Inner,
        set: Set,
        engines: HashMap<String, Built>,
        sites: Vec<Arc<pipeline::Site>>,
        revision: u64,
    ) {
        inner.set = set;
        inner.engines = engines;
        inner.revision = revision;
        // Series first, so that no transaction sees a Site without them.
        if let Some(stats) = self.registry.stats() {
            stats.activate(&sites);
        }
        self.active.store(Arc::new(Sites::new(revision, sites)));
    }

    /// Validates `set` as a whole and builds its runtime form. Engine
    /// instances whose EngineConfig is unchanged are reused from `cache`.
    fn build(
        &self,
        set: &Set,
        cache: &HashMap<String, Built>,
    ) -> Result<BuiltSet, Vec<ValidationError>> {
        self.build_set(set, cache).map_err(|f| f.errors)
    }

    /// [`build`](Self::build), saying which errors an engine's build
    /// returned (or its panic).
    fn build_set(&self, set: &Set, cache: &HashMap<String, Built>) -> Result<BuiltSet, Failed> {
        let mut errors = Vec::new();
        let mut unbuilt = BTreeSet::new();
        let err =
            |s: &Stored, path: String, message: String, line: Option<usize>| ValidationError {
                kind: Some(s.resource.kind()),
                name: Some(s.resource.name().to_owned()),
                path,
                message,
                file: s.source.as_ref().map(|(f, _)| f.clone()),
                line: line.or(s.source.as_ref().map(|(_, l)| *l)),
            };
        for s in set.values() {
            if let Some(cp) = s.clash.as_ref().and_then(|d| d.cp.as_ref()) {
                let file = s
                    .source
                    .as_ref()
                    .map_or_else(|| "a file".to_owned(), |(f, _)| f.display().to_string());
                errors.push(err(
                    s,
                    String::new(),
                    format!(
                        "defined both in {file} and by the control plane {} (config set {}); a resource file and the control plane cannot define the same name: remove it from one of them",
                        cp.url, cp.config_set
                    ),
                    None,
                ));
            }
            for issue in s.resource.validate() {
                errors.push(err(s, issue.path, issue.message, issue.line));
            }
            for (kind, name, path) in s.resource.references() {
                if !set.contains_key(&(kind, name.to_owned())) {
                    errors.push(err(
                        s,
                        path,
                        format!("{kind} {name:?} does not exist"),
                        None,
                    ));
                }
            }
        }
        // Decision 0019: the structural rules run in mode detect only. The
        // check is per engine kind, not per rule: promoting one rule to
        // block needs the per-rule switch that 0019 rule 6 defers until
        // then, not just the removal of this check.
        for s in set.values() {
            let Resource::Policy(p) = &s.resource else {
                continue;
            };
            for (i, e) in p.engines.iter().enumerate() {
                let rules = matches!(
                    set.get(&(Kind::EngineConfig, e.config.clone())).map(|c| &c.resource),
                    Some(Resource::EngineConfig(c)) if c.engine == engine_rules::KIND
                );
                if rules && e.mode == shrike_core::Mode::Block {
                    errors.push(err(
                        s,
                        format!("/engines/{i}/mode"),
                        format!(
                            "engine kind {} runs in mode detect only (decision 0019); use detect or off",
                            engine_rules::KIND
                        ),
                        None,
                    ));
                }
            }
        }
        let mut engines = HashMap::new();
        for s in set.values() {
            let Resource::EngineConfig(c) = &s.resource else {
                continue;
            };
            if let Some(b) = cache.get(&c.name)
                && b.config == *c
            {
                engines.insert(c.name.clone(), b.clone());
                continue;
            }
            let Some(factory) = self.registry.get(&c.engine) else {
                let kinds: Vec<&str> = self.registry.kinds().collect();
                errors.push(err(
                    s,
                    "/engine".into(),
                    format!(
                        "engine kind {:?} is not available in this build (available: {})",
                        c.engine,
                        if kinds.is_empty() {
                            "none".to_owned()
                        } else {
                            kinds.join(", ")
                        }
                    ),
                    None,
                ));
                continue;
            };
            if !c.spec.is_object() {
                continue; // reported by validate()
            }
            let deps = self.registry.deps(&c.name, factory.kind());
            let built =
                std::panic::catch_unwind(AssertUnwindSafe(|| factory.build(&c.spec, &deps)));
            match built {
                Ok(Ok(engine)) => {
                    engines.insert(
                        c.name.clone(),
                        Built {
                            config: c.clone(),
                            kind: factory.kind(),
                            engine,
                        },
                    );
                }
                Ok(Err(e)) => {
                    for issue in e.issues() {
                        unbuilt.insert(errors.len());
                        errors.push(err(
                            s,
                            format!("/spec{}", issue.path),
                            issue.message.clone(),
                            None,
                        ));
                    }
                }
                Err(_) => {
                    unbuilt.insert(errors.len());
                    errors.push(err(
                        s,
                        "/spec".into(),
                        "the engine panicked while building".into(),
                        None,
                    ));
                }
            }
        }
        if !errors.is_empty() {
            return Err(Failed { errors, unbuilt });
        }
        let mut policies = HashMap::new();
        for s in set.values() {
            let Resource::Policy(p) = &s.resource else {
                continue;
            };
            let entries = p
                .engines
                .iter()
                .filter_map(|e| {
                    engines.get(&e.config).map(|b| {
                        EngineEntry::new(e.config.as_str(), b.kind, e.mode, Arc::clone(&b.engine))
                    })
                })
                .collect();
            let policy = pipeline::Policy::new(entries)
                .with_body(p.body.inspect, p.body.max_bytes)
                .with_block_status(p.block.status);
            policies.insert(p.name.clone(), Arc::new(policy));
        }
        let mut exceptions: HashMap<&str, Vec<pipeline::Exception>> = HashMap::new();
        for s in set.values() {
            let Resource::Exception(x) = &s.resource else {
                continue;
            };
            match to_pipeline_exception(x) {
                Ok(e) => exceptions.entry(x.site.as_str()).or_default().push(e),
                Err(m) => errors.push(err(s, String::new(), m, None)),
            }
        }
        if !errors.is_empty() {
            return Err(Failed {
                errors,
                unbuilt: BTreeSet::new(),
            });
        }
        let mut sites = Vec::new();
        for s in set.values() {
            let Resource::Site(site) = &s.resource else {
                continue;
            };
            let Some(policy) = policies.get(&site.policy) else {
                continue; // reported as a missing reference
            };
            let built = pipeline::Site::new(site.name.as_str(), Arc::clone(policy))
                .with_fail_mode(site.fail_mode)
                .with_deadline(Duration::from_millis(u64::from(site.deadline_ms)))
                .with_exceptions(exceptions.remove(site.name.as_str()).unwrap_or_default());
            sites.push(Arc::new(built));
        }
        Ok((sites, engines))
    }
}

fn to_pipeline_exception(x: &resource::Exception) -> Result<pipeline::Exception, String> {
    let path = match &x.matcher.path {
        None => None,
        Some(p) => {
            let kind = match p.kind {
                resource::PathMatchKind::Exact => pipeline::PathMatchKind::Exact,
                resource::PathMatchKind::Prefix => pipeline::PathMatchKind::Prefix,
                resource::PathMatchKind::Pattern => pipeline::PathMatchKind::Pattern,
            };
            Some(
                pipeline::PathMatch::new(kind, Bytes::from(p.value.clone()))
                    .map_err(|e| e.to_string())?,
            )
        }
    };
    let matcher = pipeline::ExceptionMatch {
        path,
        method: x.matcher.method.clone().map(Bytes::from),
        field: x.matcher.field.clone(),
    };
    let action = match x.action {
        resource::ExceptionAction::SkipEngine => pipeline::ExceptionAction::SkipEngine,
        resource::ExceptionAction::ExcludeField => pipeline::ExceptionAction::ExcludeField,
    };
    let configs = x.configs.iter().map(|c| Arc::from(c.as_str())).collect();
    pipeline::Exception::new(x.name.as_str(), configs, matcher, action).map_err(|e| e.to_string())
}

fn cause_name(c: Cause) -> &'static str {
    match c {
        Cause::Start => "start",
        Cause::Reload => "reload",
        Cause::Write => "write",
        Cause::Apply => "apply",
        Cause::Rollback => "rollback",
        Cause::Label => "label",
        Cause::StartRepair => "start_repair",
        Cause::Delivery => "delivery",
        Cause::Detach => "detach",
    }
}

/// Why [`ConfigManager::build_set`] failed.
struct Failed {
    errors: Vec<ValidationError>,
    /// The indices in `errors` of those an engine's build returned (or its
    /// panic): possibly transient (a model file missing, for example),
    /// unlike validation and reference errors.
    unbuilt: BTreeSet<usize>,
}

/// Removes from `set`, transitively, every resource that references one
/// in `gone`, and adds it to `dropped` (#170). A removed file resource
/// takes the api-origin resource it shadowed with it: that one is added
/// too.
fn drop_dependents(set: &mut Set, mut gone: Vec<Key>, dropped: &mut Vec<Dropped>) {
    while let Some(needed) = gone.pop() {
        let referrers: Vec<Key> = set
            .iter()
            .filter(|(_, s)| {
                s.resource
                    .references()
                    .iter()
                    .any(|(k, n, _)| *k == needed.0 && *n == needed.1)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in referrers {
            if let Some(s) = set.remove(&key) {
                dropped.push(Dropped {
                    key: key.clone(),
                    origin: s.origin,
                    reason: Reason::Needs(needed.clone()),
                });
                if s.hides.is_some() {
                    dropped.push(Dropped {
                        key: key.clone(),
                        origin: Origin::Api,
                        reason: Reason::Shadowed,
                    });
                }
                gone.push(key);
            }
        }
    }
}

/// The revision a start works from (#170): the newest, or, when the
/// newest is a start repair, the revision it repaired, if still kept. So
/// every start tries again what a repair left out, and once it builds
/// (an engine that could not be built at the last start, for example)
/// all of it is back.
fn base_of(revisions: &RevisionStore) -> Option<&Record> {
    let latest = revisions.latest()?;
    if latest.public.cause == Cause::StartRepair
        && let Some(n) = latest.public.source_revision
        && let Some(rec) = revisions.get(n)
    {
        return Some(rec);
    }
    Some(latest)
}

/// For [`ConfigManager::detach`]: when the newest revision is a start
/// repair, the revision it repaired and the delivered resources of that
/// revision not in `active` (#170). `None` when there are none.
fn left_out_delivered(
    revisions: &RevisionStore,
    active: &BTreeSet<Key>,
) -> Result<Option<(u64, Vec<Key>)>, String> {
    let Some(base) = base_of(revisions).filter(|b| Some(*b) != revisions.latest()) else {
        return Ok(None);
    };
    let left_out: Vec<Key> = delivered_resources(&snapshot_set(base)?)
        .iter()
        .map(|s| key_of(&s.resource))
        .filter(|k| !active.contains(k))
        .collect();
    Ok((!left_out.is_empty()).then_some((base.public.revision, left_out)))
}

/// A resource that a start leaves out (#170).
#[derive(Clone)]
struct Dropped {
    key: Key,
    origin: Origin,
    reason: Reason,
}

#[derive(Clone)]
enum Reason {
    /// It no longer validates.
    Invalid(Vec<ValidationError>),
    /// Its engine could not be built (possibly transient).
    Unbuilt(Vec<ValidationError>),
    /// It references this resource, which was left out.
    Needs(Key),
    /// A file resource left out shadowed it.
    Shadowed,
}

impl Dropped {
    /// One line per error, as `shriked --check` prints them.
    fn lines(&self) -> Vec<String> {
        let (kind, name) = (self.key.0, &self.key.1);
        match &self.reason {
            Reason::Invalid(errors) | Reason::Unbuilt(errors) => {
                errors.iter().map(ToString::to_string).collect()
            }
            Reason::Needs((k, n)) => {
                vec![format!(
                    "{kind} {name:?}: depends on {k} {n:?}, which is left out"
                )]
            }
            Reason::Shadowed => vec![format!(
                "{kind} {name:?} (API): the file resource that shadows it is left out"
            )],
        }
    }
}

/// Logs each resource a start left out, and where it is kept: the api-
/// origin ones in `revision` (the one the start repaired), the file ones
/// in their files. For a Site, also where its requests go now: to Site
/// `default` if `set`, the repaired set, has it, else uninspected.
fn log_dropped(dropped: &[Dropped], revision: u64, set: &Set) {
    let to_default = if set.contains_key(&(Kind::Site, DEFAULT_SITE.to_owned())) {
        "its requests are inspected by Site \"default\" until it is back"
    } else {
        "its requests are allowed uninspected until it is back (Site \"default\" is not active)"
    };
    for d in dropped {
        let (kind, name) = (d.key.0.as_str(), d.key.1.as_str());
        let mut kept = format!("revision {revision} keeps it (GET /v1/revisions/{revision})");
        if d.key.0 == Kind::Site
            && d.origin != Origin::File
            && !matches!(d.reason, Reason::Shadowed)
        {
            kept = format!("{to_default}; {kept}");
        }
        match (&d.reason, d.origin) {
            (Reason::Invalid(errors), _) => tracing::error!(
                kind,
                name,
                errors = %join(errors),
                revision,
                "resource left out at start: it no longer validates; {kept}; fix it and write it again"
            ),
            (Reason::Unbuilt(errors), _) => tracing::error!(
                kind,
                name,
                errors = %join(errors),
                revision,
                "resource left out at start: its engine could not be built; retried at the next start or reload; {kept}"
            ),
            (Reason::Needs((k, n)), Origin::Api | Origin::ControlPlane) => tracing::error!(
                kind,
                name,
                needs = format!("{k} {n:?}"),
                revision,
                "resource left out at start: it depends on a resource left out; {kept}"
            ),
            (Reason::Needs((k, n)), Origin::File) => tracing::error!(
                kind,
                name,
                needs = format!("{k} {n:?}"),
                revision,
                "resource left out at start: it depends on a resource left out; its file still defines it, and a reload brings it back once what it depends on is back{}",
                if d.key.0 == Kind::Site {
                    format!("; {to_default}")
                } else {
                    String::new()
                }
            ),
            (Reason::Shadowed, _) => tracing::error!(
                kind,
                name,
                revision,
                "API resource left out at start: the file resource that shadowed it was left out; {kept}"
            ),
        }
    }
}

fn join(errors: &[ValidationError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// The active set of revision `rec`, with each shadowed resource
/// attached to the file resource that shadows it.
fn snapshot_set(rec: &Record) -> Result<Set, String> {
    let n = rec.public.revision;
    let mut set: Set = rec
        .public
        .snapshot()
        .map_err(|e| format!("revision {n}: {e}"))?
        .into_iter()
        .map(|(resource, origin, cp)| {
            let stored = Stored {
                origin,
                cp,
                ..Stored::api(resource)
            };
            (key_of(&stored.resource), stored)
        })
        .collect();
    for resource in rec
        .internal
        .shadowed()
        .map_err(|e| format!("revision {n}: {e}"))?
    {
        match set.get_mut(&key_of(&resource)) {
            Some(f) if f.origin != Origin::Api => f.hides = Some(Box::new(Stored::api(resource))),
            // Not written by this daemon.
            _ => tracing::warn!(
                revision = n,
                kind = resource.kind().as_str(),
                name = resource.name(),
                "a shadowed API resource of the revision has no file resource of its name; ignored"
            ),
        }
    }
    Ok(set)
}

/// The built-in defaults ever seeded, as recorded in `rec`.
fn seeded_of(rec: &Record) -> BTreeSet<Key> {
    rec.internal
        .seeded_defaults
        .iter()
        .map(|n| (n.kind, n.name.clone()))
        .collect()
}

/// Says in each error about an api-origin resource of `new` that a file
/// resource of `old` shadowed that it is that resource, coming back
/// because no file defines its name any more (#60 R5).
fn mark_unshadowed(old: &Set, new: &Set, errors: &mut [ValidationError]) {
    for e in errors {
        let (Some(kind), Some(name)) = (e.kind, &e.name) else {
            continue;
        };
        let key = (kind, name.clone());
        if let (Some(o), Some(n)) = (old.get(&key), new.get(&key))
            && o.origin != Origin::Api
            && n.origin == Origin::Api
        {
            let file = match &o.cp {
                Some(cp) => format!("the control plane {}", cp.url),
                None => o
                    .source
                    .as_ref()
                    .map_or_else(|| "a file".to_owned(), |(f, _)| f.display().to_string()),
            };
            e.message = format!("API resource shadowed by {file} until now: {}", e.message);
        }
    }
}

/// The api-origin resources of `set`: the active ones and the ones that
/// file or delivered resources shadow.
fn api_resources(set: &Set) -> Vec<Stored> {
    set.values()
        .filter_map(|s| match s.origin {
            Origin::Api => Some(s.clone()),
            Origin::File | Origin::ControlPlane => s.hides.as_deref().cloned(),
        })
        .collect()
}

/// The delivered resources of `set`, without what they shadow.
fn delivered_resources(set: &Set) -> Vec<Stored> {
    of_origin(set, Origin::ControlPlane)
}

/// The file-origin resources of `set`, without what they shadow.
fn file_resources(set: &Set) -> Vec<Stored> {
    of_origin(set, Origin::File)
}

fn of_origin(set: &Set, origin: Origin) -> Vec<Stored> {
    set.values()
        .filter(|s| s.origin == origin)
        .map(|s| Stored {
            hides: None,
            clash: None,
            ..s.clone()
        })
        .collect()
}

/// The api-origin resources that file resources shadow, by kind and name.
fn hidden(set: &Set) -> Vec<&Resource> {
    set.values()
        .filter_map(|s| s.hides.as_ref().map(|h| &h.resource))
        .collect()
}

fn key_of(r: &Resource) -> Key {
    (r.kind(), r.name().to_owned())
}

fn site_count(set: &Set) -> usize {
    set.keys().filter(|(k, _)| *k == Kind::Site).count()
}

/// After a start could not activate what it built (an error that build
/// did not report): nothing is active and every request is allowed.
fn fail_open(inner: &mut Inner, e: &WriteError) {
    inner.set = Set::new();
    tracing::error!(
        error = %e,
        "configuration rejected at start; no configuration is active and every request is allowed"
    );
}

/// Warns when requests can pass uninspected because no Site `default`
/// exists (#63 M3).
fn warn_without_default(set: &Set) {
    let sites = site_count(set);
    if sites == 0 {
        tracing::warn!("no Site is configured: every request is allowed uninspected");
    } else if !set.contains_key(&(Kind::Site, DEFAULT_SITE.to_owned())) {
        tracing::warn!(
            sites,
            "no Site \"default\": requests for site names without a Site are allowed uninspected"
        );
    }
}

/// What changed from `old` to `new`, by kind then name. A resource of
/// another origin taking the place of one is `replaced`, with the new
/// origin (C10 "Origins and clashes" rule 2); a delivered resource whose
/// config set or control plane changed is `updated`.
fn diff(old: &Set, new: &Set) -> Vec<Change> {
    let mut changes = Vec::new();
    for (key, n) in new {
        let (operation, origin) = match old.get(key) {
            None => (Operation::Created, None),
            Some(o) if o.origin != n.origin => (Operation::Replaced, Some(n.origin)),
            Some(o) if o.resource != n.resource || o.cp != n.cp => (Operation::Updated, None),
            Some(_) => continue,
        };
        changes.push(Change {
            kind: key.0,
            name: key.1.clone(),
            operation,
            origin,
        });
    }
    for key in old.keys() {
        if !new.contains_key(key) {
            changes.push(Change {
                kind: key.0,
                name: key.1.clone(),
                operation: Operation::Deleted,
                origin: None,
            });
        }
    }
    changes.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    changes
}

/// Reads every `*.yaml` and `*.yml` file directly in `dir`, in name order.
/// Hidden files are skipped. A missing directory holds no resources.
fn read_files(dir: &Path) -> Result<Vec<Stored>, Vec<ValidationError>> {
    let file_err = |file: &Path, line: Option<usize>, message: String| ValidationError {
        kind: None,
        name: None,
        path: String::new(),
        message,
        file: Some(file.to_owned()),
        line,
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(vec![file_err(
                dir,
                None,
                format!("cannot read directory: {e}"),
            )]);
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            !name.starts_with('.')
                && (name.ends_with(".yaml") || name.ends_with(".yml"))
                && p.is_file()
        })
        .collect();
    paths.sort();
    let mut out: Vec<Stored> = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        let text = match read_limited(&path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(file_err(&path, None, format!("cannot read file: {e}")));
                continue;
            }
        };
        for doc in yaml::split_documents(&text) {
            match Resource::from_yaml(doc.text, doc.first_line) {
                Ok(resource) => {
                    let key = (resource.kind(), resource.name().to_owned());
                    if let Some(prev) = out
                        .iter()
                        .find(|s| (s.resource.kind(), s.resource.name()) == (key.0, key.1.as_str()))
                    {
                        let (pf, pl) = prev.source.clone().unwrap_or_default();
                        errors.push(ValidationError {
                            kind: Some(key.0),
                            name: Some(key.1.clone()),
                            path: String::new(),
                            message: format!(
                                "also defined in {} line {pl}; names are unique per kind",
                                pf.display()
                            ),
                            file: Some(path.clone()),
                            line: Some(doc.first_line),
                        });
                        continue;
                    }
                    out.push(Stored {
                        origin: Origin::File,
                        source: Some((path.clone(), doc.first_line)),
                        ..Stored::api(resource)
                    });
                }
                Err(issue) => errors.push(ValidationError {
                    kind: None,
                    name: None,
                    path: issue.path,
                    message: issue.message,
                    file: Some(path.clone()),
                    line: issue.line.or(Some(doc.first_line)),
                }),
            }
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests;
