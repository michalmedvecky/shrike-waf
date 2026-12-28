//! Revisions (spec 6.5, C3 `Revision`): every activated change gets a
//! number and a full snapshot of the active resources. The last
//! [`KEEP`] are kept under `state_dir/revisions/`, one JSON file each: the
//! shape `GET /v1/revisions/{revision}` returns, plus an `internal` object
//! the API never serves ([`Internal`]).
//!
//! The api-origin resources have no other store: each revision file is a
//! complete snapshot of them (the active ones in `resources`, the shadowed
//! ones in `internal`), written in one atomic step.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::resource::{CpSource, Kind, Origin, Resource};
use crate::state_fs;

/// How many revisions are kept.
pub const KEEP: usize = 50;

/// What created a revision (C3 `RevisionSummary.cause`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// The configuration loaded at start differed from the last revision
    /// (or seeded the defaults).
    Start,
    /// `SIGHUP` or `POST /v1/reload`.
    Reload,
    /// `PUT`, `PATCH` or `DELETE` of one resource.
    Write,
    /// `POST /v1/apply`.
    Apply,
    /// `POST /v1/revisions/{revision}/rollback`.
    Rollback,
    /// Exceptions created by labelling an event.
    Label,
    /// At start, the newest revision held api-origin resources that no
    /// longer validate or whose engine could not be built: they and what
    /// depends on them were left out (#170). `source_revision` is the
    /// revision repaired, which keeps them.
    StartRepair,
    /// A bundle delivered by the control plane (C10).
    Delivery,
    /// At start without a `control_plane` block, the delivered resources
    /// adopted as api resources (C10 "Detach"; not written yet).
    Detach,
}

/// What a write did to one resource (C3 `Change.operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// The resource is new.
    Created,
    /// The resource changed.
    Updated,
    /// The resource is gone.
    Deleted,
    /// A resource of another origin took its place (a file or delivery
    /// shadows an api resource, or the api resource is back).
    Replaced,
}

/// One changed resource (C3 `Change`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// The kind.
    pub kind: Kind,
    /// The name.
    pub name: String,
    /// What happened.
    pub operation: Operation,
    /// For `replaced`, the origin of the resource now active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// A revision with its snapshot (C3 `Revision`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Revision {
    /// The number, counting up from 1.
    pub revision: u64,
    /// When it was activated.
    pub time: String,
    /// What created it.
    pub cause: Cause,
    /// For `rollback`, the revision rolled back to; for `start_repair`,
    /// the revision repaired.
    pub source_revision: Option<u64>,
    /// What changed against the previous revision.
    pub changes: Vec<Change>,
    /// Every active resource, ordered by kind then name, with `origin`.
    pub resources: Vec<Value>,
}

impl Revision {
    /// The snapshot's resources with their origins and, for delivered
    /// ones, where they come from.
    pub fn snapshot(&self) -> Result<Vec<Snap>, String> {
        self.resources
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let Some(origin) = v
                    .get("origin")
                    .and_then(Value::as_str)
                    .and_then(Origin::parse)
                else {
                    return Err(format!("resources/{i}: missing or unknown origin"));
                };
                let cp = match (origin, v.get("control_plane")) {
                    (Origin::ControlPlane, Some(cp)) => Some(
                        serde_json::from_value::<CpSource>(cp.clone())
                            .map_err(|e| format!("resources/{i}/control_plane: {e}"))?,
                    ),
                    (Origin::ControlPlane, None) => {
                        return Err(format!("resources/{i}: control_plane missing"));
                    }
                    _ => None,
                };
                Resource::from_json(v.clone())
                    .map(|r| (r, origin, cp))
                    .map_err(|e| format!("resources/{i}{}: {}", e.path, e.message))
            })
            .collect()
    }
}

/// One resource of a snapshot: the resource, its origin and, for a
/// delivered one, where it comes from.
pub type Snap = (Resource, Origin, Option<CpSource>);

/// What a revision file keeps besides the C3 `Revision`; never served by
/// the API. Both fields are absent from files written before they existed,
/// which then hold nothing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Internal {
    /// The api-origin resources that file or delivered resources shadow
    /// (#60 R5, C10), in their API form with origin `api`. They are active
    /// again once no file or delivery defines their name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadowed: Vec<Value>,
    /// The built-in defaults ever seeded (#63 M4): never seeded again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seeded_defaults: Vec<Name>,
}

impl Internal {
    fn is_empty(&self) -> bool {
        self.shadowed.is_empty() && self.seeded_defaults.is_empty()
    }

    /// The shadowed resources.
    pub fn shadowed(&self) -> Result<Vec<Resource>, String> {
        self.shadowed
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Resource::from_json(v.clone())
                    .map_err(|e| format!("internal/shadowed/{i}{}: {}", e.path, e.message))
            })
            .collect()
    }
}

/// A resource's kind and name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Name {
    /// The kind.
    pub kind: Kind,
    /// The name.
    pub name: String,
}

/// One revision file: the C3 `Revision` and the [`Internal`] state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// What the API serves.
    #[serde(flatten)]
    pub public: Revision,
    /// What it does not.
    #[serde(default, skip_serializing_if = "Internal::is_empty")]
    pub internal: Internal,
}

/// The kept revisions on disk, oldest first in memory.
#[derive(Debug)]
pub struct RevisionStore {
    dir: PathBuf,
    revisions: Vec<Record>,
}

fn file_name(n: u64) -> String {
    format!("{n:020}.json")
}

/// Reads every revision file in `dir`, oldest first. A file that cannot
/// be read or parsed is an error.
fn read_all(dir: &Path) -> Result<Vec<Record>, String> {
    let mut numbers = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(n) = name
            .strip_suffix(".json")
            .and_then(|s| s.parse::<u64>().ok())
        {
            numbers.push(n);
        }
    }
    numbers.sort_unstable();
    let mut revisions = Vec::with_capacity(numbers.len());
    for n in numbers {
        let path = dir.join(file_name(n));
        let text = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let corrupt = |e: String| {
            format!(
                "revision file {} is corrupt: {e}; move it out of the way to start",
                path.display()
            )
        };
        let rev: Record = serde_json::from_slice(&text).map_err(|e| corrupt(e.to_string()))?;
        if rev.public.revision != n {
            return Err(format!(
                "revision file {} holds revision {}",
                path.display(),
                rev.public.revision
            ));
        }
        rev.public.snapshot().map_err(corrupt)?;
        rev.internal.shadowed().map_err(corrupt)?;
        revisions.push(rev);
    }
    Ok(revisions)
}

impl RevisionStore {
    /// Opens `state_dir/revisions`, creating it if needed, and reads every
    /// kept revision. A revision file that cannot be read is an error: the
    /// daemon refuses to start rather than fall back to an older
    /// configuration without saying so.
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        let dir = state_dir.join("revisions");
        state_fs::create_dir(&dir)?;
        let revisions = read_all(&dir)?;
        let mut store = RevisionStore { dir, revisions };
        store.prune();
        Ok(store)
    }

    /// The revisions in `state_dir/revisions`, read with the same checks
    /// as [`open`](Self::open) but without creating, pruning or writing
    /// anything (`shriked --check`); the store must not be written to. No
    /// directory means none; a directory that cannot be looked at
    /// (permissions) is an error, so that a check never falls back to the
    /// defaults without saying so.
    pub fn read_only(state_dir: &Path) -> Result<Self, String> {
        let dir = state_dir.join("revisions");
        let revisions = match dir.try_exists() {
            Ok(true) => read_all(&dir)?,
            Ok(false) => Vec::new(),
            Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
        };
        Ok(RevisionStore { dir, revisions })
    }

    /// The newest revision.
    pub fn latest(&self) -> Option<&Record> {
        self.revisions.last()
    }

    /// The revision numbered `n`, if kept.
    pub fn get(&self, n: u64) -> Option<&Record> {
        self.revisions
            .binary_search_by_key(&n, |r| r.public.revision)
            .ok()
            .map(|i| &self.revisions[i])
    }

    /// The kept revisions, newest first, as the API serves them.
    pub fn list(&self) -> impl Iterator<Item = &Revision> {
        self.revisions.iter().rev().map(|r| &r.public)
    }

    /// Writes `rev` durably (temporary file, fsync, rename, fsync of the
    /// directory), then drops revisions beyond [`KEEP`].
    pub fn push(&mut self, rev: Record) -> Result<(), String> {
        let n = rev.public.revision;
        let bytes = serde_json::to_vec_pretty(&rev).map_err(|e| e.to_string())?;
        let path = self.dir.join(file_name(n));
        let tmp = self.dir.join(format!(".{}.tmp", file_name(n)));
        let write = || -> std::io::Result<()> {
            let mut f = state_fs::create_file(&tmp)?;
            f.write_all(&bytes)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        if let Err(e) = write() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot write {}: {e}", path.display()));
        }
        // Once renamed, the revision is in place and a restart would load
        // it, so it counts as committed even if the directory fsync fails
        // (review R6).
        if let Err(e) = fs::File::open(&self.dir).and_then(|d| d.sync_all()) {
            tracing::warn!(
                revision = n,
                error = %e,
                "revision written, but syncing its directory failed"
            );
        }
        self.revisions.push(rev);
        self.prune();
        Ok(())
    }

    fn prune(&mut self) {
        while self.revisions.len() > KEEP {
            let old = self.revisions.remove(0);
            let _ = fs::remove_file(self.dir.join(file_name(old.public.revision)));
        }
    }
}
