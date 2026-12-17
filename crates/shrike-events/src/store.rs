//! The SQLite store (contract C7 "The store").
//!
//! [`Writer`] is the one connection that inserts batches and runs retention;
//! it lives on the writer thread ([`crate::queue`]). [`EventStore`] is the
//! read side offered to the event endpoints (W7b): list, get, summary and
//! set-label. Both open the same database file; SQLite's WAL mode lets
//! readers run beside the writer.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, params};
use shrike_core::{Action, TransactionId, Verdict, base64};

use crate::record::{Event, Label};
use crate::redact::Redacted;
use crate::time;

/// The schema version in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

/// Batch size and deletes per transaction (C4 fixed limits).
pub const DELETE_CHUNK: usize = 1000;

/// The WAL is truncated to this after each checkpoint (C4).
pub const JOURNAL_SIZE_LIMIT: i64 = 64 << 20;

/// The memory budget of one page of `GET /v1/events` (C3 "Pagination"):
/// a page ends once its list items add up to this many bytes of JSON.
pub const PAGE_BUDGET: usize = 8 << 20;

/// The longest one list page may read (C3 "Time budget"); summaries get
/// [`SUMMARY_BUDGET`].
/// Both run on read connections that other API calls share, and a scan
/// over a large store with JSON filters takes seconds (README,
/// "Benchmark"). 2 s keeps an interactive call and the calls queued
/// behind it responsive, and is long enough for a summary over a typical
/// day of events. A list page cut by it carries a cursor at the last row
/// read; a summary cut by it is [`StoreError::OverBudget`].
pub const READ_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// The longest one summary may read (C3 "Time budget"). Summaries run on
/// their own connection, so a long one delays only other summaries, never
/// a list page. 10 s covers the field summaries the `set-mode block`
/// preflight sends over a full default store (about 2.4 times the
/// 200 000-event benchmark, whose slowest summary takes 3.6 s).
pub const SUMMARY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// [`SUMMARY_BUDGET`] as a multiple of [`READ_BUDGET`], so that one test
/// budget scales both.
const SUMMARY_SCALE: u32 = (SUMMARY_BUDGET.as_secs() / READ_BUDGET.as_secs()) as u32;

/// How long after [`READ_BUDGET`] a list page's statement is interrupted
/// if one row alone holds it up; the page ends at the budget otherwise.
const STEP_SLACK: std::time::Duration = std::time::Duration::from_millis(500);

/// Summary keys longer than this are grouped by their first this many
/// bytes (C3 `getEventSummary`), so no group key is unbounded.
pub const SUMMARY_KEY_BYTES: usize = 512;

const SCHEMA: &str = "
CREATE TABLE events (
    id BLOB NOT NULL UNIQUE,
    time_ms INTEGER NOT NULL,
    stored_at INTEGER NOT NULL,
    site TEXT NOT NULL,
    action TEXT NOT NULL,
    client_ip BLOB,
    client TEXT NOT NULL,
    path BLOB NOT NULL,
    engines TEXT NOT NULL,
    reasons TEXT NOT NULL,
    max_score REAL,
    group_reason TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT 'none',
    label_version INTEGER NOT NULL DEFAULT 0,
    normaliser_version INTEGER NOT NULL,
    decoded_path BLOB NOT NULL,
    record BLOB NOT NULL
);
CREATE INDEX events_time ON events (time_ms, id);
CREATE INDEX events_stored ON events (stored_at, id);
CREATE INDEX events_label_time ON events (label, time_ms);
CREATE TABLE label_exceptions (
    event_id BLOB NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    etag TEXT NOT NULL,
    PRIMARY KEY (event_id, name)
);
";

/// Why the store could not open.
#[derive(Debug)]
pub enum OpenError {
    /// The database was written by a newer daemon (a downgrade): it is left
    /// untouched and the store stays off.
    TooNew(i64),
    /// Anything else, with a message naming the path.
    Other(String),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::TooNew(v) => write!(
                f,
                "the event store has schema version {v}, newer than this shriked knows ({SCHEMA_VERSION}); it is left untouched and events are not stored"
            ),
            OpenError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for OpenError {}

/// A failed batch insert.
#[derive(Debug)]
pub enum WriteError {
    /// `SQLITE_FULL`: the size cap (`max_page_count`) or the disk is full.
    Full,
    /// Any other error.
    Other(rusqlite::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::Full => f.write_str("the event store or its disk is full"),
            WriteError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<rusqlite::Error> for WriteError {
    fn from(e: rusqlite::Error) -> Self {
        match &e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::DiskFull => {
                WriteError::Full
            }
            _ => WriteError::Other(e),
        }
    }
}

/// The database file of a state directory: `state_dir/events/events.db`.
pub fn db_path(state_dir: &Path) -> PathBuf {
    state_dir.join("events").join("events.db")
}

/// One event ready to insert: the record JSON and the columns the filters
/// use, computed on the request runtime so the writer only inserts.
#[derive(Debug, Clone)]
pub struct Queued {
    id: [u8; 16],
    time_ms: i64,
    site: String,
    action: &'static str,
    client_ip: Option<[u8; 16]>,
    client: String,
    path: Vec<u8>,
    engines: String,
    reasons: String,
    max_score: Option<f64>,
    group_reason: String,
    normaliser_version: u32,
    decoded_path: Vec<u8>,
    record: Vec<u8>,
}

/// An IP address as 16 bytes, IPv4 mapped into IPv6, so that CIDR filters
/// compare byte strings.
fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

impl Queued {
    /// The row of a redacted event.
    pub fn new(r: &Redacted, normaliser_version: u32) -> Self {
        let e = &r.event;
        let mut engines = String::from(",");
        let mut reasons = String::from(",");
        let mut max_score: Option<f64> = None;
        let mut best: Option<(f64, &str)> = None;
        let mut enforced: Option<&str> = None;
        for d in &e.decisions {
            if !engines.contains(&format!(",{},", d.engine)) {
                engines.push_str(&d.engine);
                engines.push(',');
            }
            let Some(dec) = &d.decision else { continue };
            let score = dec.score.get();
            max_score = Some(max_score.map_or(score, |m: f64| m.max(score)));
            let detecting = dec.verdict != Verdict::Pass || !dec.findings.is_empty();
            if detecting {
                let reason = dec.reason.as_str();
                if !reasons.contains(&format!(",{reason},")) {
                    reasons.push_str(reason);
                    reasons.push(',');
                }
                if best.is_none_or(|(s, _)| score > s) {
                    best = Some((score, reason));
                }
            }
            if e.enforced_by.as_deref() == Some(d.config.as_str())
                && matches!(dec.verdict, Verdict::Block | Verdict::Allow)
                && d.mode == shrike_core::Mode::Block
            {
                enforced = Some(dec.reason.as_str());
            }
        }
        let group_reason = enforced.or(best.map(|(_, r)| r)).unwrap_or("").to_string();
        let path_end = e
            .target
            .iter()
            .position(|&b| b == b'?')
            .unwrap_or(e.target.len());
        Queued {
            id: e.id.to_bytes(),
            time_ms: e.time_ms,
            site: e.site.clone(),
            action: e.action.as_str(),
            client_ip: e.client.map(|a| ip16(a.ip())),
            client: e.client.map(|a| a.ip().to_string()).unwrap_or_default(),
            path: e.target[..path_end].to_vec(),
            engines,
            reasons,
            max_score,
            group_reason,
            normaliser_version,
            decoded_path: r.decoded_path.clone(),
            record: e.to_json(),
        }
    }

    /// The bytes this row holds, counted against the queue's byte budget.
    pub fn size(&self) -> usize {
        self.record.len()
            + self.decoded_path.len()
            + self.path.len()
            + self.site.len()
            + self.client.len()
            + self.engines.len()
            + self.reasons.len()
            + self.group_reason.len()
            + 128
    }
}

/// How long the integrity check at start may run. `PRAGMA quick_check`
/// reads the whole file; past this budget the check is abandoned and the
/// store opens, so a large store never delays readiness by much (a corrupt
/// page found later fails its batch, which is counted as `store_error`).
pub const CHECK_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

/// Interrupts the statement running on a connection once a budget has
/// passed, until dropped. Drop it before the connection is used for
/// anything else: dropping it stops and joins the timer, so a late
/// interrupt never reaches a later statement. (An interrupt while no
/// statement runs does nothing.)
struct Interrupter(Option<(std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>)>);

impl Interrupter {
    fn start(conn: &Connection, budget: std::time::Duration) -> Interrupter {
        let interrupt = conn.get_interrupt_handle();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let timer = std::thread::spawn(move || {
            if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(budget) {
                interrupt.interrupt();
            }
        });
        Interrupter(Some((done, timer)))
    }
}

impl Drop for Interrupter {
    fn drop(&mut self) {
        if let Some((done, timer)) = self.0.take() {
            drop(done);
            let _ = timer.join();
        }
    }
}

fn is_interrupt(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::OperationInterrupted)
}

fn is_corruption(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _)
        if matches!(f.code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
}

/// What a read-only look at an existing database found.
enum Health {
    Ok,
    Corrupt(String),
}

/// Looks at an existing database read-only: its schema version first (a
/// newer one is left untouched: C7), then `PRAGMA quick_check` within
/// [`CHECK_BUDGET`]. Only SQLite's corruption errors (`SQLITE_CORRUPT`,
/// `SQLITE_NOTADB`) and a failed check mean corrupt; any other error (a
/// permission, a lock) is an open error and the file is left alone.
fn inspect(path: &Path) -> Result<Health, OpenError> {
    let other =
        |e: &dyn fmt::Display| OpenError::Other(format!("event store {}: {e}", path.display()));
    let conn = match Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(e) if is_corruption(&e) => return Ok(Health::Corrupt(e.to_string())),
        Err(e) => return Err(other(&e)),
    };
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| other(&e))?;
    let version: i64 = match conn.query_row("PRAGMA user_version", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) if is_corruption(&e) => return Ok(Health::Corrupt(e.to_string())),
        Err(e) => return Err(other(&e)),
    };
    if version > SCHEMA_VERSION {
        return Err(OpenError::TooNew(version));
    }
    // A timer interrupts the check at the budget, unless it ends first.
    let timer = Interrupter::start(&conn, CHECK_BUDGET);
    let check = conn.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0));
    drop(timer);
    match check {
        Ok(r) if r == "ok" => Ok(Health::Ok),
        Ok(r) => Ok(Health::Corrupt(r)),
        Err(e) if is_corruption(&e) => Ok(Health::Corrupt(e.to_string())),
        Err(e) if is_interrupt(&e) => {
            tracing::info!(
                path = %path.display(),
                "the event store's integrity check ran out of time and was skipped"
            );
            Ok(Health::Ok)
        }
        Err(e) => Err(other(&e)),
    }
}

/// The moved-aside corrupt files next to `path` (`events.db.corrupt-*`,
/// with their `-wal` and `-shm`).
fn corrupt_files(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.corrupt-", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect()
}

fn remove_files(files: &[PathBuf]) {
    for f in files {
        if let Err(e) = fs::remove_file(f) {
            tracing::warn!(path = %f.display(), error = %e, "cannot remove a corrupt event store file");
        }
    }
}

/// Moves a corrupt database aside to `events.db.corrupt-<time>`, removing
/// earlier corrupt files: at most one is kept (C7).
fn move_aside(path: &Path, why: &str) -> Result<(), OpenError> {
    let other =
        |e: &dyn fmt::Display| OpenError::Other(format!("event store {}: {e}", path.display()));
    remove_files(&corrupt_files(path));
    let aside = format!(
        "{}.corrupt-{}",
        path.display(),
        time::format_ms(time::now_ms())
    );
    tracing::error!(
        path = %path.display(),
        moved_to = aside.as_str(),
        reason = why,
        "the event store is corrupt; it was moved aside and a new one is created"
    );
    fs::rename(path, &aside).map_err(|e| other(&e))?;
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", path.display()));
        if p.exists() {
            let _ = fs::rename(&p, format!("{aside}{suffix}"));
        }
    }
    Ok(())
}

/// The bytes the store may use: `max_bytes` less the kept corrupt file,
/// which counts against it (C7). A corrupt file larger than half of
/// `max_bytes`, or older than the labelled events' age bound, is deleted
/// instead, so the store keeps at least half and the disk holds at most
/// `max_bytes` of events.
fn cap_after_corrupt(path: &Path, max_bytes: u64, max_age_ms: i64) -> u64 {
    let files = corrupt_files(path);
    if files.is_empty() {
        return max_bytes;
    }
    let size: u64 = files
        .iter()
        .filter_map(|f| fs::metadata(f).ok())
        .map(|m| m.len())
        .sum();
    let old = files
        .iter()
        .filter_map(|f| fs::metadata(f).and_then(|m| m.modified()).ok())
        .filter_map(|t| t.elapsed().ok())
        .any(|age| i64::try_from(age.as_millis()).unwrap_or(i64::MAX) > 2 * max_age_ms);
    if size > max_bytes / 2 || old {
        remove_files(&files);
        return max_bytes;
    }
    max_bytes - size
}

/// Opens or creates the database: directory 0700, file 0600, an existing
/// file inspected read-only first (version, then a bounded integrity check;
/// a corrupt one moved aside), schema created, pragmas set.
fn open_db(path: &Path) -> Result<Connection, OpenError> {
    let other =
        |e: &dyn fmt::Display| OpenError::Other(format!("event store {}: {e}", path.display()));
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| other(&e))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| other(&e))?;
    }
    if path.exists()
        && let Health::Corrupt(why) = inspect(path)?
    {
        move_aside(path, &why)?;
    }
    // Created here with mode 0600; SQLite gives the WAL and shm files the
    // database file's mode.
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| other(&e))?;
    let conn = Connection::open(path).map_err(|e| other(&e))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| other(&e))?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| other(&e))?;
    if version > SCHEMA_VERSION {
        return Err(OpenError::TooNew(version));
    }
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| other(&e))?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .map_err(|e| other(&e))?;
    conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT)
        .map_err(|e| other(&e))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| other(&e))?;
    if version == 0 {
        conn.execute_batch(&format!(
            "BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
        ))
        .map_err(|e| other(&e))?;
    }
    Ok(conn)
}

/// Caps the file at `bytes` with `PRAGMA max_page_count`.
fn set_cap(conn: &Connection, bytes: u64) -> rusqlite::Result<()> {
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let pages = i64::try_from(bytes).unwrap_or(i64::MAX) / page_size;
    conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |_| Ok(()))
}

/// The writer's connection.
pub struct Writer {
    conn: Connection,
    path: PathBuf,
    /// `events.max_bytes`.
    max_bytes: u64,
    /// The bytes the store may use: `max_bytes` less a kept corrupt file.
    cap: u64,
    max_age_ms: i64,
    last_stored_at: i64,
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl Writer {
    /// Opens or creates the store at `path` (C7 "The store").
    pub fn open(path: &Path, max_bytes: u64, max_age_days: u32) -> Result<Writer, OpenError> {
        let conn = open_db(path)?;
        let max_age_ms = i64::from(max_age_days) * 86_400_000;
        let cap = cap_after_corrupt(path, max_bytes, max_age_ms);
        set_cap(&conn, cap)
            .map_err(|e| OpenError::Other(format!("event store {}: {e}", path.display())))?;
        let last_stored_at: i64 = conn
            .query_row("SELECT coalesce(max(stored_at), 0) FROM events", [], |r| {
                r.get(0)
            })
            .map_err(|e| OpenError::Other(format!("event store {}: {e}", path.display())))?;
        Ok(Writer {
            conn,
            path: path.to_path_buf(),
            max_bytes,
            cap,
            max_age_ms,
            last_stored_at,
        })
    }

    /// Inserts a batch in one transaction. `stored_at` is taken inside it
    /// and is above the previous batch's (C7 "Export": an export's `until`
    /// is at most the newest `stored_at` plus one, so a later batch never
    /// commits below it, even after the clock steps back).
    pub fn insert(&mut self, batch: &[Queued]) -> Result<(), WriteError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored_at = time::now_ms().max(self.last_stored_at + 1);
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO events (id, time_ms, stored_at, site, action, client_ip, client, path, \
                 engines, reasons, max_score, group_reason, normaliser_version, decoded_path, record) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            for q in batch {
                stmt.execute(params![
                    &q.id[..],
                    q.time_ms,
                    stored_at,
                    q.site,
                    q.action,
                    q.client_ip.as_ref().map(|b| &b[..]),
                    q.client,
                    q.path,
                    q.engines,
                    q.reasons,
                    q.max_score,
                    q.group_reason,
                    q.normaliser_version,
                    q.decoded_path,
                    q.record,
                ])?;
            }
        }
        tx.commit()?;
        self.last_stored_at = stored_at;
        Ok(())
    }

    /// The bytes of the database in use: pages in use times page size.
    pub fn bytes_in_use(&self) -> rusqlite::Result<u64> {
        let (pages, free, size): (i64, i64, i64) = self.conn.query_row(
            "SELECT (SELECT page_count FROM pragma_page_count()), (SELECT freelist_count FROM pragma_freelist_count()), (SELECT page_size FROM pragma_page_size())",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(u64::try_from((pages - free) * size).unwrap_or(0))
    }

    /// Deletes up to `limit` (at most [`DELETE_CHUNK`]) events matching
    /// `where_`, oldest first, in one transaction. Returns how many went.
    fn delete_chunk(
        &self,
        where_: &str,
        arg: Option<i64>,
        limit: usize,
    ) -> rusqlite::Result<usize> {
        let limit = limit.clamp(1, DELETE_CHUNK);
        let sql = format!(
            "DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE {where_} ORDER BY time_ms LIMIT {limit})"
        );
        match arg {
            Some(a) => self.conn.execute(&sql, [a]),
            None => self.conn.execute(&sql, []),
        }
    }

    /// How many events to delete to bring `in_use` down to `target`, from
    /// the average event size, plus one; so a small store is not emptied by
    /// one chunk.
    fn to_delete(&self, in_use: u64, target: u64) -> rusqlite::Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let count = u64::try_from(count).unwrap_or(0).max(1);
        let avg = (in_use / count).max(1);
        Ok(usize::try_from(in_use.saturating_sub(target) / avg + 1).unwrap_or(DELETE_CHUNK))
    }

    /// Retention (C7): events past their age, then, while more than 90% of
    /// `max_bytes` is in use, the oldest unlabelled events, then the oldest
    /// labelled ones. Returns how many events were deleted.
    pub fn retention(&mut self, now_ms: i64) -> rusqlite::Result<usize> {
        // A kept corrupt file past the age bound goes, and its room returns.
        if self.cap < self.max_bytes {
            let cap = cap_after_corrupt(&self.path, self.max_bytes, self.max_age_ms);
            if cap != self.cap {
                self.cap = cap;
                set_cap(&self.conn, cap)?;
            }
        }
        let mut deleted = 0;
        for (where_, cutoff) in [
            ("label = 'none' AND time_ms < ?1", now_ms - self.max_age_ms),
            (
                "label <> 'none' AND time_ms < ?1",
                now_ms - 2 * self.max_age_ms,
            ),
        ] {
            loop {
                let n = self.delete_chunk(where_, Some(cutoff), DELETE_CHUNK)?;
                deleted += n;
                if n < DELETE_CHUNK {
                    break;
                }
            }
        }
        let high = self.cap / 10 * 9;
        for where_ in ["label = 'none'", "label <> 'none'"] {
            loop {
                let in_use = self.bytes_in_use()?;
                if in_use <= high {
                    break;
                }
                let n = self.delete_chunk(where_, None, self.to_delete(in_use, high)?)?;
                deleted += n;
                if n == 0 {
                    break;
                }
            }
        }
        Ok(deleted)
    }
}

/// An exception a label created, with its `ETag` at creation (C3
/// `labelEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelException {
    /// The exception's name.
    pub name: String,
    /// Its `ETag` when the label created it.
    pub etag: String,
}

/// One event read back with the data kept beside it (C7 "The record").
#[derive(Debug, Clone)]
pub struct StoredEvent {
    /// The event, with its current label.
    pub event: Event,
    /// The event's `ETag`; it changes only when the label changes.
    pub etag: String,
    /// The bytes of the normalised `path` field.
    pub decoded_path: Vec<u8>,
    /// `NORMALISER_VERSION` of the daemon that wrote it.
    pub normaliser_version: u32,
    /// The exceptions earlier labels created.
    pub label_exceptions: Vec<LabelException>,
}

/// A client filter: one address or a CIDR range (C3 `client`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientFilter {
    lo: [u8; 16],
    hi: [u8; 16],
}

impl ClientFilter {
    /// Parses `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`.
    pub fn parse(s: &str) -> Option<ClientFilter> {
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u32>().ok()?)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().ok()?;
        let (base, max) = match ip {
            IpAddr::V4(_) => (96, 32),
            IpAddr::V6(_) => (0, 128),
        };
        let bits = bits.unwrap_or(max);
        if bits > max || (s.contains('/') && s.ends_with('/')) {
            return None;
        }
        let prefix = base + bits;
        let v = u128::from_be_bytes(ip16(ip));
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        Some(ClientFilter {
            lo: (v & mask).to_be_bytes(),
            hi: (v | !mask).to_be_bytes(),
        })
    }
}

/// The filters of `GET /v1/events` and the summary (C3), resolved: times as
/// milliseconds since the epoch.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// `time` at or after.
    pub since_ms: Option<i64>,
    /// `time` before.
    pub until_ms: Option<i64>,
    /// The Site.
    pub site: Option<String>,
    /// The final action.
    pub action: Option<Action>,
    /// An engine kind with at least one decision.
    pub engine: Option<String>,
    /// A reason of a detecting decision.
    pub reason: Option<String>,
    /// At least one decision scored at or above.
    pub min_score: Option<f64>,
    /// The label.
    pub label: Option<Label>,
    /// The client address or range.
    pub client: Option<ClientFilter>,
    /// A byte prefix of the stored target up to its query.
    pub path: Option<Vec<u8>>,
    /// A flag of the event (C7 `flags`). `would_block` together with
    /// `config` means that config's own decision was a `detect`-mode
    /// `block`.
    pub flag: Option<String>,
    /// An EngineConfig with at least one decision.
    pub config: Option<String>,
}

impl Filter {
    /// `WHERE` clauses and their values.
    fn sql(&self) -> (String, Vec<rusqlite::types::Value>) {
        let (time, rest, v) = self.sql_split();
        (format!("{time} AND {rest}"), v)
    }

    /// The time clauses (which the `events_time` index serves) and the
    /// other filters, as two clauses over one list of values.
    fn sql_split(&self) -> (String, String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value as V;
        let mut t = vec!["1".to_string()];
        let mut w = vec!["1".to_string()];
        let mut v: Vec<V> = Vec::new();
        let mut add = |clause: &str, val: V, w: &mut Vec<String>| {
            v.push(val);
            w.push(clause.replace('?', &format!("?{}", v.len())));
        };
        if let Some(s) = self.since_ms {
            add("time_ms >= ?", V::Integer(s), &mut t);
        }
        if let Some(u) = self.until_ms {
            add("time_ms < ?", V::Integer(u), &mut t);
        }
        if let Some(s) = &self.site {
            add("site = ?", V::Text(s.clone()), &mut w);
        }
        if let Some(a) = self.action {
            add("action = ?", V::Text(a.as_str().into()), &mut w);
        }
        if let Some(e) = &self.engine {
            add("instr(engines, ?) > 0", V::Text(format!(",{e},")), &mut w);
        }
        if let Some(r) = &self.reason {
            add("instr(reasons, ?) > 0", V::Text(format!(",{r},")), &mut w);
        }
        if let Some(m) = self.min_score {
            add("max_score >= ?", V::Real(m), &mut w);
        }
        if let Some(l) = self.label {
            add("label = ?", V::Text(l.as_str().into()), &mut w);
        }
        if let Some(c) = self.client {
            add("client_ip >= ?", V::Blob(c.lo.to_vec()), &mut w);
            add("client_ip <= ?", V::Blob(c.hi.to_vec()), &mut w);
        }
        if let Some(p) = &self.path {
            let n = p.len();
            add(
                &format!("substr(path, 1, {n}) = ?"),
                V::Blob(p.clone()),
                &mut w,
            );
        }
        // Flags and configs are only in the record: these read its JSON.
        // `CAST AS TEXT`: a BLOB argument would be read as JSONB.
        match (self.flag.as_deref(), &self.config) {
            (Some("would_block"), Some(c)) => {
                add(
                    "EXISTS (SELECT 1 FROM json_each(CAST(record AS TEXT), '$.decisions') AS d \
                     WHERE d.value ->> '$.config' = ? AND d.value ->> '$.mode' = 'detect' \
                     AND d.value ->> '$.decision.verdict' = 'block')",
                    V::Text(c.clone()),
                    &mut w,
                );
            }
            (flag, config) => {
                if let Some(f) = flag {
                    add(
                        "EXISTS (SELECT 1 FROM json_each(CAST(record AS TEXT), '$.flags') \
                         WHERE value = ?)",
                        V::Text(f.to_owned()),
                        &mut w,
                    );
                }
                if let Some(c) = config {
                    add(
                        "EXISTS (SELECT 1 FROM json_each(CAST(record AS TEXT), '$.decisions') AS d \
                         WHERE d.value ->> '$.config' = ?)",
                        V::Text(c.clone()),
                        &mut w,
                    );
                }
            }
        }
        (t.join(" AND "), w.join(" AND "), v)
    }

    /// A short digest of the filters as the client sent them (`sent`) and
    /// of the filters other than the times, so a cursor is valid only with
    /// the filters it was issued for. The times are left out: a relative
    /// `since=1h` resolves differently on every page, and the cursor
    /// carries the times of its first page instead.
    fn digest(&self, sent: &str) -> u64 {
        // FNV-1a over the Debug form: stable within one daemon build, which
        // is all a cursor needs.
        let rest = Filter {
            since_ms: None,
            until_ms: None,
            ..self.clone()
        };
        let s = format!("{sent:?}{rest:?}");
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in s.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
        h
    }
}

/// One page of `GET /v1/events`.
#[derive(Debug, Clone)]
pub struct EventPage {
    /// The events, newest first (by `time`, then `id`), read without
    /// headers and body; serialize them with [`Event::to_list_item_json`].
    pub items: Vec<Event>,
    /// The cursor of the next page, or `None` at the end.
    pub next_cursor: Option<String>,
}

/// Where a cursor points: after `(t, id)`, with the times of the page
/// that issued the first cursor.
struct Cursor {
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    t: i64,
    id: [u8; 16],
}

/// The dimension of a summary (C3 `group_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    /// The reason that ended the pipeline, else the highest-scoring
    /// detecting decision's, else empty.
    Reason,
    /// The stored target up to its query, as bytes.
    Path,
    /// The client address, empty when there is none.
    Client,
    /// The Site.
    Site,
    /// The field of the event's highest-scoring finding (class `budget`
    /// left out; of the `config` filter's decisions when it is set), header
    /// names in ASCII lower case; none without such a finding.
    Field,
    /// [`Path`](Self::Path), then [`Field`](Self::Field).
    PathField,
}

/// The finding field of a group: its location kind and name bytes, as the
/// record stores them (C3 `FieldRef`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupField {
    /// The location kind, such as `query`.
    pub kind: String,
    /// The name; empty for kinds without one.
    pub name: Vec<u8>,
}

/// One group of a summary. `key` is bytes: only `path` can be non-UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The group's key: the path for [`GroupBy::PathField`], empty for
    /// [`GroupBy::Field`].
    pub key: Vec<u8>,
    /// The field, for [`GroupBy::Field`] and [`GroupBy::PathField`]; `None`
    /// for events without a finding, and for the other dimensions.
    pub field: Option<GroupField>,
    /// Events in it.
    pub count: u64,
    /// Distinct client addresses among them (events without one do not
    /// count).
    pub clients: u64,
}

/// A summary (C3 `EventSummaryReport`, without the resolved times, which
/// the caller knows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Matching events.
    pub total: u64,
    /// The largest groups, largest first (ties by key).
    pub groups: Vec<Group>,
    /// Events in the groups beyond `limit`.
    pub other_count: u64,
}

/// A store error for the API: the message is for the log.
#[derive(Debug)]
pub enum StoreError {
    /// A cursor that is malformed or was issued for other filters.
    BadCursor,
    /// The read did not finish within its budget ([`SUMMARY_BUDGET`] for a
    /// summary, [`READ_BUDGET`] for a list page that read no row): narrow the time
    /// range or add filters.
    OverBudget,
    /// The store failed.
    Db(rusqlite::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::BadCursor => f.write_str("the cursor is not valid for these filters"),
            StoreError::OverBudget => f.write_str("the read ran past its time budget"),
            StoreError::Db(e) => write!(f, "event store: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        if is_interrupt(&e) {
            StoreError::OverBudget
        } else {
            StoreError::Db(e)
        }
    }
}

/// Why a label was not set.
#[derive(Debug)]
pub enum LabelError {
    /// No such event (never stored, or deleted by retention).
    NotFound,
    /// `If-Match` did not match the event's `ETag`.
    PreconditionFailed,
    /// The store failed.
    Db(rusqlite::Error),
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LabelError::NotFound => f.write_str("no such event"),
            LabelError::PreconditionFailed => {
                f.write_str("the event's ETag does not match If-Match")
            }
            LabelError::Db(e) => write!(f, "event store: {e}"),
        }
    }
}

impl std::error::Error for LabelError {}

impl From<rusqlite::Error> for LabelError {
    fn from(e: rusqlite::Error) -> Self {
        LabelError::Db(e)
    }
}

fn etag(version: i64) -> String {
    format!("\"l{version}\"")
}

/// The read side of the store, for the event endpoints (W7b) and the
/// export. Methods block on SQLite; call them from a blocking thread.
pub struct EventStore {
    /// Get and set-label: short statements.
    conn: Mutex<Connection>,
    /// A read-only connection for list, which may scan long ranges: in WAL
    /// mode it neither blocks nor waits for the writer or `conn`.
    reader: Mutex<Connection>,
    /// The same for summaries, so a list page never waits behind one.
    summarizer: Mutex<Connection>,
    labelling: Mutex<()>,
    /// [`READ_BUDGET`], shorter in tests.
    read_budget: std::time::Duration,
}

impl fmt::Debug for EventStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventStore").finish_non_exhaustive()
    }
}

/// A row of the export.
#[derive(Debug)]
pub(crate) struct ExportRow {
    pub(crate) stored_at: i64,
    pub(crate) id: Vec<u8>,
    pub(crate) normaliser_version: u32,
    pub(crate) event: Event,
}

fn read_event(record: &[u8], label: &str) -> rusqlite::Result<Event> {
    let mut e = Event::from_json(record).map_err(|m| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, m.into())
    })?;
    e.label = Label::parse(label).unwrap_or_default();
    Ok(e)
}

impl EventStore {
    /// Opens an existing store for reading and labelling. The writer
    /// ([`Writer::open`]) creates it.
    pub fn open(path: &Path) -> Result<EventStore, OpenError> {
        let other =
            |e: rusqlite::Error| OpenError::Other(format!("event store {}: {e}", path.display()));
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(other)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(other)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(other)?;
        Ok(EventStore {
            conn: Mutex::new(conn),
            reader: Mutex::new(reader(path).map_err(other)?),
            summarizer: Mutex::new(reader(path).map_err(other)?),
            labelling: Mutex::new(()),
            read_budget: READ_BUDGET,
        })
    }

    /// Opens an existing store read-only (the export).
    pub fn open_read_only(path: &Path) -> Result<EventStore, OpenError> {
        let other =
            |e: rusqlite::Error| OpenError::Other(format!("event store {}: {e}", path.display()));
        if !path.exists() {
            return Err(OpenError::Other(format!(
                "no event store at {}",
                path.display()
            )));
        }
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(other)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(other)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(other)?;
        if version > SCHEMA_VERSION {
            return Err(OpenError::TooNew(version));
        }
        Ok(EventStore {
            conn: Mutex::new(conn),
            reader: Mutex::new(reader(path).map_err(other)?),
            summarizer: Mutex::new(reader(path).map_err(other)?),
            labelling: Mutex::new(()),
            read_budget: READ_BUDGET,
        })
    }

    /// The store with another time budget for list pages and summaries
    /// than [`READ_BUDGET`]: for tests and benchmarks.
    #[doc(hidden)]
    #[must_use]
    pub fn with_read_budget(mut self, budget: std::time::Duration) -> EventStore {
        self.read_budget = budget;
        self
    }

    /// A lock that serialises labelling (C3 `labelEvent`): the caller holds
    /// it from reading the event to storing the label and its exceptions,
    /// so two labels of one event cannot interleave. Reads do not take it.
    pub fn labelling(&self) -> std::sync::MutexGuard<'_, ()> {
        self.labelling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reader(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn summarizer(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.summarizer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Events matching `filter`, newest first, at most `limit` (1 to 1000),
    /// in a page of at most [`PAGE_BUDGET`] bytes, with a cursor bound to
    /// no `sent` filters: for tests and tools. The API uses
    /// [`list_page`](Self::list_page).
    #[doc(hidden)]
    pub fn list(
        &self,
        filter: &Filter,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<EventPage, StoreError> {
        self.list_page(filter, "", cursor, limit, PAGE_BUDGET)
    }

    /// Events matching `filter`, newest first, at most `limit` (1 to 1000).
    ///
    /// `sent` is the filters as the client sent them (the query string
    /// without `cursor` and `limit`), so a relative `since` is the same
    /// filter on every page. With a `cursor`, the times of `filter` are
    /// replaced by those the cursor carries: the window of the first page
    /// stays fixed. The page ends early, with a cursor, once its items
    /// (read without headers and body) add up to `budget` bytes of JSON;
    /// it holds at least one item then. Rows are pulled one by one and
    /// reading stops there, so memory stays within `budget` plus two items.
    ///
    /// A page also ends after the store's read budget ([`READ_BUDGET`]),
    /// with the items found so far (perhaps none) and a cursor at the last
    /// row read, matching or not: a rare filter over a large range is
    /// paged through in bounded steps instead of one unbounded scan.
    pub fn list_page(
        &self,
        filter: &Filter,
        sent: &str,
        cursor: Option<&str>,
        limit: usize,
        budget: usize,
    ) -> Result<EventPage, StoreError> {
        Ok(self.list_counted(filter, sent, cursor, limit, budget)?.0)
    }

    /// [`list_page`](Self::list_page), and the number of rows it read.
    pub(crate) fn list_counted(
        &self,
        filter: &Filter,
        sent: &str,
        cursor: Option<&str>,
        limit: usize,
        budget: usize,
    ) -> Result<(EventPage, usize), StoreError> {
        let limit = limit.clamp(1, 1000);
        let digest = filter.digest(sent);
        let mut filter = filter.clone();
        let mut after = None;
        if let Some(c) = cursor {
            let c = decode_cursor(c, digest).ok_or(StoreError::BadCursor)?;
            filter.since_ms = c.since_ms;
            filter.until_ms = c.until_ms;
            after = Some((c.t, c.id.to_vec()));
        }
        let (where_, matches, values) = keyset(&filter, after.as_ref());
        // Every row in the time window comes back, in index order; the
        // other filters decide only whether its record is read. So the
        // reader always knows the last row scanned, and a page cut by the
        // time budget resumes after it. `CAST AS TEXT`: a BLOB argument
        // would be read as JSONB.
        let sql = format!(
            "SELECT time_ms, id, label, CASE WHEN {matches} THEN \
             json_remove(CAST(record AS TEXT), '$.headers', '$.body') END \
             FROM events WHERE {where_} ORDER BY time_ms DESC, id DESC"
        );
        let conn = self.reader();
        let deadline = std::time::Instant::now() + self.read_budget;
        // The deadline is checked after each row, which gives the exact
        // cursor. The interrupt, a little later, only stops a single step
        // that takes long by itself (it should not: rows come in index
        // order, one record each).
        let timer = Interrupter::start(&conn, self.read_budget + STEP_SLACK);
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(values.iter()))?;
        let mut items = Vec::new();
        let mut size = 0usize;
        // The last row considered: the next page starts after it.
        let mut scanned: Option<(i64, Vec<u8>)> = None;
        let mut more = false;
        let mut read = 0usize;
        loop {
            let r = match rows.next() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(e) if is_interrupt(&e) => {
                    more = true;
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            read += 1;
            let record = r.get_ref(3)?.as_bytes_or_null().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, e.into())
            })?;
            if let Some(record) = record {
                if items.len() == limit || (!items.is_empty() && size >= budget) {
                    more = true;
                    break;
                }
                let label: String = r.get(2)?;
                size += record.len();
                items.push(read_event(record, &label)?);
            }
            scanned = Some((r.get(0)?, r.get(1)?));
            if std::time::Instant::now() >= deadline {
                more = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        drop(timer);
        let next_cursor = match (more, scanned) {
            (false, _) => None,
            (true, Some((t, id))) => Some(encode_cursor(&filter, t, &id, digest)),
            // Interrupted before the first row: nothing to resume from.
            (true, None) => return Err(StoreError::OverBudget),
        };
        Ok((EventPage { items, next_cursor }, read))
    }

    /// One event in full.
    pub fn get(&self, id: TransactionId) -> Result<Option<StoredEvent>, StoreError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT label, label_version, decoded_path, normaliser_version, record FROM events WHERE id = ?1",
                [&id.to_bytes()[..]],
                |r| {
                    let label: String = r.get(0)?;
                    let v: i64 = r.get(1)?;
                    let path: Vec<u8> = r.get(2)?;
                    let nv: u32 = r.get(3)?;
                    let record: Vec<u8> = r.get(4)?;
                    Ok((read_event(&record, &label)?, v, path, nv))
                },
            )
            .optional()?;
        let Some((event, v, decoded_path, normaliser_version)) = row else {
            return Ok(None);
        };
        let label_exceptions = label_exceptions(&conn, id)?;
        Ok(Some(StoredEvent {
            event,
            etag: etag(v),
            decoded_path,
            normaliser_version,
            label_exceptions,
        }))
    }

    /// Counts of the matching events grouped by `group_by`, the largest
    /// `limit` groups first (ties by key), each with its count of distinct
    /// client addresses. Keys are cut to [`SUMMARY_KEY_BYTES`]; field names
    /// are not (C5 cuts them at 1024 bytes). One `GROUP BY` in one read
    /// transaction on the read-only connection: SQLite groups, and counts
    /// distinct clients per group, in its own bounded cache and temporary
    /// files, and a top-`limit` sort, so memory does not grow with the
    /// number of distinct keys or clients. It runs on its own read-only
    /// connection, so labels and list pages do not wait for it, and ends
    /// with [`StoreError::OverBudget`] after [`SUMMARY_BUDGET`]. The total is a window sum over the groups, so
    /// the filters are evaluated once. The field dimensions read each
    /// matching record's JSON once more.
    pub fn summary(
        &self,
        group_by: GroupBy,
        filter: &Filter,
        limit: usize,
    ) -> Result<Summary, StoreError> {
        let (where_, mut values) = filter.sql();
        let limit = limit.clamp(1, 1000);
        let cut = |key: &str| format!("coalesce(substr({key}, 1, {SUMMARY_KEY_BYTES}), x'')");
        let key = match group_by {
            GroupBy::Reason => Some("CAST(group_reason AS BLOB)"),
            GroupBy::Path => Some("path"),
            GroupBy::Client => Some("CAST(client AS BLOB)"),
            GroupBy::Site => Some("CAST(site AS BLOB)"),
            GroupBy::Field | GroupBy::PathField => None,
        };
        let groups_sql = if let Some(key) = key {
            format!(
                "SELECT {} AS k, NULL, count(*) AS n, count(DISTINCT client_ip), \
                 sum(count(*)) OVER () \
                 FROM events WHERE {where_} GROUP BY k ORDER BY n DESC, k LIMIT {limit}",
                cut(key)
            )
        } else {
            let path = if group_by == GroupBy::PathField {
                cut("path")
            } else {
                "x''".to_string()
            };
            let config = match &filter.config {
                Some(c) => {
                    values.push(rusqlite::types::Value::Text(c.clone()));
                    format!("AND d.value ->> '$.config' = ?{}", values.len())
                }
                None => String::new(),
            };
            // The top finding per event (highest score, then record order)
            // as one JSON value, so the subquery runs once per row. Header
            // names are folded to lower case in SQL, so that names which
            // differ only in case group together; a name that is not UTF-8
            // is folded by `shrike_lower_base64` (registered on the
            // connection by `reader`).
            format!(
                "SELECT {path} AS k, ( \
                   SELECT json_object('kind', f.value ->> '$.field.kind', \
                     'name', CASE WHEN f.value ->> '$.field.kind' = 'header' \
                       THEN lower(f.value ->> '$.field.name') ELSE f.value ->> '$.field.name' END, \
                     'name_base64', CASE WHEN f.value ->> '$.field.kind' = 'header' \
                       THEN shrike_lower_base64(f.value ->> '$.field.name_base64') \
                       ELSE f.value ->> '$.field.name_base64' END) \
                   FROM json_each(CAST(record AS TEXT), '$.decisions') AS d, \
                     json_each(d.value, '$.decision.findings') AS f \
                   WHERE f.value ->> '$.class' IS NOT 'budget' {config} \
                   ORDER BY f.value ->> '$.score' DESC, d.key, f.key LIMIT 1) AS fv, \
                 count(*) AS n, count(DISTINCT client_ip), sum(count(*)) OVER () \
                 FROM events WHERE {where_} GROUP BY k, fv ORDER BY n DESC, k, fv LIMIT {limit}"
            )
        };
        let conn = self.summarizer();
        let timer = Interrupter::start(&conn, self.read_budget * SUMMARY_SCALE);
        let mut total = 0;
        // One statement: one read transaction, so one snapshot.
        let groups = {
            let mut stmt = conn.prepare(&groups_sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |r| {
                let field = r
                    .get_ref(1)?
                    .as_str_or_null()
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?
                    .map(group_field)
                    .transpose()?;
                Ok((
                    Group {
                        key: r.get(0)?,
                        field,
                        count: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                        clients: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    },
                    r.get::<_, i64>(4)?,
                ))
            })?;
            let mut groups = Vec::new();
            for row in rows {
                let (g, t) = row?;
                total = t;
                groups.push(g);
            }
            groups
        };
        drop(timer);
        // No rows: no events matched.
        let total = u64::try_from(total).unwrap_or(0);
        let shown: u64 = groups.iter().map(|g| g.count).sum();
        Ok(Summary {
            total,
            groups,
            other_count: total.saturating_sub(shown),
        })
    }

    /// The exceptions earlier labels of the event created.
    pub fn label_exceptions(&self, id: TransactionId) -> Result<Vec<LabelException>, StoreError> {
        Ok(label_exceptions(&self.conn(), id)?)
    }

    /// Sets the label and replaces the event's label bookkeeping, in one
    /// transaction. `if_match` is compared with the event's `ETag` (`*`
    /// matches any). Returns the new `ETag`, which differs from the old one
    /// only when the label changed.
    pub fn set_label(
        &self,
        id: TransactionId,
        label: Label,
        if_match: Option<&str>,
        exceptions: &[LabelException],
    ) -> Result<String, LabelError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let key = id.to_bytes();
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT label, label_version FROM events WHERE id = ?1",
                [&key[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((old, v)) = row else {
            return Err(LabelError::NotFound);
        };
        if let Some(m) = if_match
            && m != "*"
            && m != etag(v)
        {
            return Err(LabelError::PreconditionFailed);
        }
        let v = if old == label.as_str() { v } else { v + 1 };
        tx.execute(
            "UPDATE events SET label = ?1, label_version = ?2 WHERE id = ?3",
            params![label.as_str(), v, &key[..]],
        )?;
        tx.execute(
            "DELETE FROM label_exceptions WHERE event_id = ?1",
            [&key[..]],
        )?;
        for e in exceptions {
            tx.execute(
                "INSERT OR REPLACE INTO label_exceptions (event_id, name, etag) VALUES (?1, ?2, ?3)",
                params![&key[..], e.name, e.etag],
            )?;
        }
        tx.commit()?;
        Ok(etag(v))
    }

    /// Puts back a label, its version and its bookkeeping exactly as they
    /// were (`etag` as [`get`](Self::get) returned it), after a label call
    /// whose exception change failed: the event's `ETag` is then what it
    /// was before the call.
    pub fn restore_label(
        &self,
        id: TransactionId,
        label: Label,
        etag: &str,
        exceptions: &[LabelException],
    ) -> Result<(), LabelError> {
        let v: i64 = etag
            .strip_prefix("\"l")
            .and_then(|r| r.strip_suffix('"'))
            .and_then(|n| n.parse().ok())
            .ok_or(LabelError::PreconditionFailed)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let key = id.to_bytes();
        let n = tx.execute(
            "UPDATE events SET label = ?1, label_version = ?2 WHERE id = ?3",
            params![label.as_str(), v, &key[..]],
        )?;
        if n == 0 {
            return Err(LabelError::NotFound);
        }
        tx.execute(
            "DELETE FROM label_exceptions WHERE event_id = ?1",
            [&key[..]],
        )?;
        for e in exceptions {
            tx.execute(
                "INSERT OR REPLACE INTO label_exceptions (event_id, name, etag) VALUES (?1, ?2, ?3)",
                params![&key[..], e.name, e.etag],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The newest commit time in the store, if it holds any event.
    pub(crate) fn newest_stored_at(&self) -> rusqlite::Result<Option<i64>> {
        self.conn()
            .query_row("SELECT max(stored_at) FROM events", [], |r| r.get(0))
    }

    /// Up to `n` events with `since <= stored_at < until`, after `after` in
    /// `(stored_at, id)` order; one short read transaction.
    pub(crate) fn export_chunk(
        &self,
        since: Option<i64>,
        until: i64,
        after: Option<&(i64, Vec<u8>)>,
        n: usize,
    ) -> rusqlite::Result<Vec<ExportRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(
            "SELECT stored_at, id, normaliser_version, label, record FROM events \
             WHERE stored_at < ?1 AND stored_at >= ?2 AND (stored_at > ?3 OR (stored_at = ?3 AND id > ?4)) \
             ORDER BY stored_at, id LIMIT ?5",
        )?;
        let (after_t, after_id) = match after {
            Some((t, id)) => (*t, id.clone()),
            None => (i64::MIN, Vec::new()),
        };
        let rows = stmt.query_map(
            params![
                until,
                since.unwrap_or(i64::MIN),
                after_t,
                after_id,
                n as i64
            ],
            |r| {
                let label: String = r.get(3)?;
                let record: Vec<u8> = r.get(4)?;
                Ok(ExportRow {
                    stored_at: r.get(0)?,
                    id: r.get(1)?,
                    normaliser_version: r.get(2)?,
                    event: read_event(&record, &label)?,
                })
            },
        )?;
        rows.collect()
    }
}

/// A summary's field key: `{"kind", "name", "name_base64"}` with one name
/// null.
fn group_field(json: &str) -> rusqlite::Result<GroupField> {
    #[derive(serde::Deserialize)]
    struct Key {
        kind: String,
        name: Option<String>,
        name_base64: Option<String>,
    }
    let bad = |m: &str| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, m.into())
    };
    let k: Key = serde_json::from_str(json).map_err(|_| bad("a summary field key is not JSON"))?;
    let name = match (k.name, k.name_base64) {
        (Some(n), _) => n.into_bytes(),
        (None, Some(b)) => base64::decode(&b).ok_or_else(|| bad("a field name is not base64"))?,
        (None, None) => Vec::new(),
    };
    Ok(GroupField { kind: k.kind, name })
}

fn label_exceptions(conn: &Connection, id: TransactionId) -> rusqlite::Result<Vec<LabelException>> {
    let mut stmt = conn.prepare_cached(
        "SELECT name, etag FROM label_exceptions WHERE event_id = ?1 ORDER BY name",
    )?;
    let rows = stmt.query_map([&id.to_bytes()[..]], |r| {
        Ok(LabelException {
            name: r.get(0)?,
            etag: r.get(1)?,
        })
    })?;
    rows.collect()
}

/// A read-only connection of an [`EventStore`]. Temporary data of the
/// summary's grouping goes to files, not memory.
fn reader(path: &Path) -> rusqlite::Result<Connection> {
    use rusqlite::functions::FunctionFlags;
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    c.pragma_update(None, "temp_store", "FILE")?;
    c.create_scalar_function(
        "shrike_lower_base64",
        1,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| Ok(ctx.get::<Option<String>>(0)?.map(|b| lower_base64(&b))),
    )?;
    Ok(c)
}

/// A base64 name with its bytes folded to ASCII lower case, as a header
/// name that is UTF-8 is folded by SQL's `lower`. Not base64: unchanged.
fn lower_base64(b: &str) -> String {
    match base64::decode(b) {
        Some(bytes) => base64::encode(&bytes.to_ascii_lowercase()),
        None => b.to_owned(),
    }
}

/// The `WHERE` clause of `filter`'s time window and rows after `after` in
/// `list` order, the clause of its other filters, and their values.
fn keyset(
    filter: &Filter,
    after: Option<&(i64, Vec<u8>)>,
) -> (String, String, Vec<rusqlite::types::Value>) {
    let (mut where_, matches, mut values) = filter.sql_split();
    if let Some((t, id)) = after {
        values.push(rusqlite::types::Value::Integer(*t));
        values.push(rusqlite::types::Value::Blob(id.clone()));
        let (a, b) = (values.len() - 1, values.len());
        where_ = format!("{where_} AND (time_ms < ?{a} OR (time_ms = ?{a} AND id < ?{b}))");
    }
    (where_, matches, values)
}

fn push_time(raw: &mut Vec<u8>, t: Option<i64>) {
    raw.push(u8::from(t.is_some()));
    raw.extend_from_slice(&t.unwrap_or(0).to_be_bytes());
}

fn read_time(raw: &[u8]) -> Option<Option<i64>> {
    let t = i64::from_be_bytes(raw[1..9].try_into().ok()?);
    match raw[0] {
        0 => Some(None),
        1 => Some(Some(t)),
        _ => None,
    }
}

/// Cursor layout: `t`, `id`, `since`, `until` (each a presence byte and
/// eight bytes), the filter digest; base64url without padding.
const CURSOR_LEN: usize = 8 + 16 + 9 + 9 + 8;

fn encode_cursor(filter: &Filter, t: i64, id: &[u8], digest: u64) -> String {
    let mut raw = Vec::with_capacity(CURSOR_LEN);
    raw.extend_from_slice(&t.to_be_bytes());
    raw.extend_from_slice(id);
    push_time(&mut raw, filter.since_ms);
    push_time(&mut raw, filter.until_ms);
    raw.extend_from_slice(&digest.to_be_bytes());
    base64::encode(&raw)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn decode_cursor(c: &str, digest: u64) -> Option<Cursor> {
    let mut s = c.replace('-', "+").replace('_', "/");
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    let raw = base64::decode(&s)?;
    if raw.len() != CURSOR_LEN || raw[CURSOR_LEN - 8..] != digest.to_be_bytes() {
        return None;
    }
    Some(Cursor {
        t: i64::from_be_bytes(raw[..8].try_into().ok()?),
        id: raw[8..24].try_into().ok()?,
        since_ms: read_time(&raw[24..33])?,
        until_ms: read_time(&raw[33..42])?,
    })
}

#[cfg(test)]
pub(crate) mod tests;
