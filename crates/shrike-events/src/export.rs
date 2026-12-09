//! `shriked events export` (contract C7 "Export"): the events committed in
//! a range, as a directory with `events.jsonl.gz` and `manifest.json`.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::store::EventStore;
use crate::time;

/// The export format's version (C7 "Versioning").
pub const FORMAT_VERSION: u32 = 1;
/// Events read per read transaction.
pub const CHUNK: usize = 1000;
/// `--until` defaults to and is clamped to now minus this (C7).
pub const UNTIL_MARGIN_MS: i64 = 60_000;

/// What to export.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// The database file.
    pub db: PathBuf,
    /// The directory to create; it must not exist.
    pub out: PathBuf,
    /// `--since`: commit times at or after (ms since the epoch).
    pub since_ms: Option<i64>,
    /// `--until`: commit times before (ms since the epoch).
    pub until_ms: Option<i64>,
    /// `instance.name`.
    pub instance: String,
    /// The daemon's version.
    pub shriked_version: String,
}

/// `manifest.json` (C7 "Layout").
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Manifest {
    /// Always `shrike-events`.
    pub format: &'static str,
    /// [`FORMAT_VERSION`].
    pub format_version: u32,
    /// When the export was written.
    pub created_at: String,
    /// The daemon's version.
    pub shriked_version: String,
    /// `instance.name`.
    pub instance: String,
    /// The start of the range (commit times).
    pub since: String,
    /// The end of the range, exclusive (commit times).
    pub until: String,
    /// Events in the data file.
    pub event_count: u64,
    /// The distinct normaliser versions of the exported events, ascending.
    pub normaliser_versions: Vec<u32>,
    /// The data file.
    pub data: DataFile,
    /// The redaction placeholder.
    pub redaction: Redaction,
}

/// The data file entry of the manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DataFile {
    /// `events.jsonl.gz`.
    pub file: &'static str,
    /// Its size.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 of the compressed file.
    pub sha256: String,
}

/// The redaction entry of the manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Redaction {
    /// `__redacted_<n>__`.
    pub placeholder: &'static str,
}

/// Counts and hashes what goes through it.
struct Hashing<W> {
    inner: W,
    hash: Sha256,
    len: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Writes the export. On failure the directory is removed and the error is
/// returned as a message.
pub fn export(opts: &ExportOptions) -> Result<Manifest, String> {
    let now = time::now_ms();
    let latest = now - UNTIL_MARGIN_MS;
    let until = opts.until_ms.map_or(latest, |u| u.min(latest));
    if let Some(s) = opts.since_ms
        && s > until
    {
        return Err(format!(
            "--since {} is after the end of the range {}",
            time::format_ms(s),
            time::format_ms(until)
        ));
    }
    let store = EventStore::open_read_only(&opts.db).map_err(|e| e.to_string())?;
    // `until` is also capped by the store's own commit clock: every later
    // batch commits at the newest `stored_at` plus one or above (the writer
    // keeps `stored_at` increasing), so a chained export misses nothing
    // even if the wall clock steps back after this one (C7 "Export").
    let newest = store
        .newest_stored_at()
        .map_err(|e| format!("reading the event store: {e}"))?;
    let since = opts.since_ms.unwrap_or(0);
    let until = until.min(newest.map_or(since, |n| n + 1).max(since));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out)
        .map_err(|e| format!("cannot create {}: {e}", opts.out.display()))?;
    let result = write_export(&store, opts, until, now);
    if result.is_err() {
        let _ = fs::remove_dir_all(&opts.out);
    }
    result
}

fn write_export(
    store: &EventStore,
    opts: &ExportOptions,
    until: i64,
    now: i64,
) -> Result<Manifest, String> {
    let data_path = opts.out.join("events.jsonl.gz");
    let io_err = |e: io::Error| format!("writing {}: {e}", data_path.display());
    let file = create_file(&data_path).map_err(io_err)?;
    let mut gz = GzEncoder::new(
        Hashing {
            inner: BufWriter::new(file),
            hash: Sha256::new(),
            len: 0,
        },
        Compression::default(),
    );
    let mut count = 0u64;
    let mut versions = BTreeSet::new();
    let mut oldest: Option<i64> = None;
    let mut after: Option<(i64, Vec<u8>)> = None;
    loop {
        let rows = store
            .export_chunk(opts.since_ms, until, after.as_ref(), CHUNK)
            .map_err(|e| format!("reading the event store: {e}"))?;
        let n = rows.len();
        for row in rows {
            oldest.get_or_insert(row.stored_at);
            versions.insert(row.normaliser_version);
            let mut line = row.event.to_json();
            line.push(b'\n');
            gz.write_all(&line).map_err(io_err)?;
            count += 1;
            after = Some((row.stored_at, row.id));
        }
        if n < CHUNK {
            break;
        }
    }
    let mut hashing = gz.finish().map_err(io_err)?;
    hashing.flush().map_err(io_err)?;
    let Hashing { inner, hash, len } = hashing;
    let file = inner.into_inner().map_err(|e| io_err(e.into_error()))?;
    file.sync_all().map_err(io_err)?;
    let sha256 = hash
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let manifest = Manifest {
        format: "shrike-events",
        format_version: FORMAT_VERSION,
        created_at: time::format_ms(now),
        shriked_version: opts.shriked_version.clone(),
        instance: opts.instance.clone(),
        since: time::format_ms(opts.since_ms.or(oldest).unwrap_or(until)),
        until: time::format_ms(until),
        event_count: count,
        normaliser_versions: versions.into_iter().collect(),
        data: DataFile {
            file: "events.jsonl.gz",
            size_bytes: len,
            sha256,
        },
        redaction: Redaction {
            placeholder: "__redacted_<n>__",
        },
    };
    // Written last, so its presence means the export is complete.
    let path = opts.out.join("manifest.json");
    let m_err = |e: io::Error| format!("writing {}: {e}", path.display());
    let mut text = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    text.push(b'\n');
    let mut f = create_file(&path).map_err(m_err)?;
    f.write_all(&text).map_err(m_err)?;
    f.sync_all().map_err(m_err)?;
    Ok(manifest)
}
