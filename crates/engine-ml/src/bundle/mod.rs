//! Loading a model bundle (`.swm`) exactly as contract C6 specifies
//! (`dev-docs/contracts/model-bundle.md`, "What the engine checks on
//! build"): every check, in order, stopping at the first failure, each with
//! its stable error code.
//!
//! The bundle is read from the bytes the artifact store returned, in memory;
//! nothing is written to disk. [`load`] borrows the bytes and returns
//! sessions and manifest values only, so the caller drops the bundle bytes
//! once it returns (C6 "Tar layout", memory).

use std::fmt;

use ort::session::Session;
use shrike_core::ConfigError;
use shrike_core::prefilter::prefilter_clears;
use shrike_core::window::{SEQUENCE_LENGTH, windows};

pub mod json;
pub mod manifest;
pub mod onnx;
pub mod tar;
pub mod vectors;

pub use manifest::{CLASSES, Manifest, ThresholdPair, Thresholds};

use crate::session::{self, CLASS_COUNT};

/// The largest bundle (C6 B2).
pub const MAX_BUNDLE_BYTES: usize = 64 << 20;
/// Size limits of the four files, in tar order.
pub const MAX_FILE_BYTES: [usize; 4] = [1 << 20, 32 << 20, 16 << 20, 256 << 10];
/// The golden check's tolerance: absolute, per class, per window (spec 9.3).
pub const GOLDEN_TOLERANCE: f64 = 0.02;
/// Windows per inference call in the golden check (C6: "in batches of up
/// to 32 windows, records mixed").
pub const GOLDEN_BATCH: usize = 32;
/// The longest error message (C6 "Error codes").
pub const MAX_MESSAGE_BYTES: usize = 512;

/// The stable error codes of C6 (B12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// Check 1: the artifact store could not open the reference.
    Artifact,
    /// Checks 2 and 4: the bundle or one of its files is too large.
    Size,
    /// Check 3: tar rules.
    Tar,
    /// Check 5: the manifest's shape.
    Manifest,
    /// Check 6: unsupported bundle format.
    Format,
    /// Check 7.
    NormaliserVersion,
    /// Check 8.
    PrefilterVersion,
    /// Check 9.
    Window,
    /// Check 10.
    Tokens,
    /// Check 11.
    Classes,
    /// Check 12: threshold order.
    Thresholds,
    /// Check 13.
    ModelCard,
    /// Checks 14a and 14b.
    Model,
    /// Check 15.
    Vectors,
    /// Check 16.
    Golden,
}

impl Code {
    /// Every code, in check order.
    pub const ALL: [Code; 15] = [
        Code::Artifact,
        Code::Size,
        Code::Tar,
        Code::Manifest,
        Code::Format,
        Code::NormaliserVersion,
        Code::PrefilterVersion,
        Code::Window,
        Code::Tokens,
        Code::Classes,
        Code::Thresholds,
        Code::ModelCard,
        Code::Model,
        Code::Vectors,
        Code::Golden,
    ];

    /// The code as C6 writes it, such as `bundle.tar`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::Artifact => "bundle.artifact",
            Code::Size => "bundle.size",
            Code::Tar => "bundle.tar",
            Code::Manifest => "bundle.manifest",
            Code::Format => "bundle.format",
            Code::NormaliserVersion => "bundle.normaliser_version",
            Code::PrefilterVersion => "bundle.prefilter_version",
            Code::Window => "bundle.window",
            Code::Tokens => "bundle.tokens",
            Code::Classes => "bundle.classes",
            Code::Thresholds => "bundle.thresholds",
            Code::ModelCard => "bundle.model_card",
            Code::Model => "bundle.model",
            Code::Vectors => "bundle.vectors",
            Code::Golden => "bundle.golden",
        }
    }
}

/// A failed load check: its code and one sentence of detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleError {
    /// The stable code.
    pub code: Code,
    /// What failed; never model or vector bytes beyond ids and numbers.
    pub detail: String,
}

impl BundleError {
    /// An error with `code` and `detail`.
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        BundleError {
            code,
            detail: detail.into(),
        }
    }

    /// The C6 message, `<code>: <detail>`, at most 512 bytes.
    pub fn message(&self) -> String {
        let mut s = format!("{}: {}", self.code.as_str(), self.detail);
        if s.len() > MAX_MESSAGE_BYTES {
            let mut end = MAX_MESSAGE_BYTES;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        s
    }

    /// The engine config error: one issue at `/model` (C1 point 18).
    pub fn into_config_error(self) -> ConfigError {
        ConfigError::single("/model", self.message())
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for BundleError {}

/// A bundle that passed every check: its manifest values and one ONNX
/// Runtime session per requested worker, each checked with the golden
/// vectors.
pub struct Loaded {
    /// What the engine keeps of the manifest.
    pub manifest: Manifest,
    /// The sessions, each verified by the golden check.
    pub sessions: Vec<Session>,
    /// Windows the golden check ran per session.
    pub golden_windows: usize,
}

impl fmt::Debug for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loaded")
            .field("manifest", &self.manifest)
            .field("sessions", &self.sessions.len())
            .field("golden_windows", &self.golden_windows)
            .finish()
    }
}

/// Runs checks 2 to 16 on `bytes` (check 1 is the artifact store's) and
/// builds `sessions` sessions (at least one). Every session serves traffic,
/// so the golden check runs on each.
pub fn load(bytes: &[u8], sessions: usize) -> Result<Loaded, BundleError> {
    // 2.
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::new(
            Code::Size,
            format!(
                "the bundle is {} bytes, at most {MAX_BUNDLE_BYTES} are allowed",
                bytes.len()
            ),
        ));
    }
    // 3.
    let entries = tar::read(bytes)?;
    // 4.
    let files = [
        entries.manifest,
        entries.model,
        entries.vectors,
        entries.model_card,
    ];
    for ((name, data), max) in tar::NAMES.iter().zip(files).zip(MAX_FILE_BYTES) {
        if data.len() > max {
            return Err(BundleError::new(
                Code::Size,
                format!("{name} is {} bytes, at most {max} are allowed", data.len()),
            ));
        }
    }
    // 5 to 12.
    let manifest = manifest::check(entries.manifest)?;
    // 13.
    if entries.model_card.is_empty() {
        return Err(BundleError::new(Code::ModelCard, "MODEL_CARD.md is empty"));
    }
    if std::str::from_utf8(entries.model_card).is_err() {
        return Err(BundleError::new(
            Code::ModelCard,
            "MODEL_CARD.md is not valid UTF-8",
        ));
    }
    // 14a.
    onnx::check(entries.model)?;
    // 14b.
    let mut built = Vec::with_capacity(sessions.max(1));
    for _ in 0..sessions.max(1) {
        let s = session::build(entries.model).map_err(|e| BundleError::new(Code::Model, e))?;
        session::check_io(&s).map_err(|e| BundleError::new(Code::Model, e))?;
        built.push(s);
    }
    // 15.
    let vectors = vectors::parse(entries.vectors)?;
    // 16.
    let mut golden_windows = 0;
    for s in &mut built {
        golden_windows = golden(s, &vectors)?;
    }
    Ok(Loaded {
        manifest,
        sessions: built,
        golden_windows,
    })
}

/// Check 16 on one session: the prefilter result and the window count of
/// every record, then every probability within the tolerance. Windows of
/// all records are run in batches of up to 32, records mixed. Returns the
/// number of windows run.
pub fn golden(session: &mut Session, vectors: &[vectors::Vector]) -> Result<usize, BundleError> {
    let err = |d: String| BundleError::new(Code::Golden, d);
    // (record index, window index) of every window, with its tokens.
    let mut slots: Vec<(usize, usize)> = Vec::new();
    let mut tokens: Vec<i64> = Vec::new();
    for (r, v) in vectors.iter().enumerate() {
        if prefilter_clears(&v.value) {
            if !v.windows.is_empty() {
                return Err(err(format!(
                    "vector {:?}: the prefilter clears the value, but {} windows are expected",
                    v.id,
                    v.windows.len()
                )));
            }
            continue;
        }
        let ws = windows(&v.value);
        if ws.len() != v.windows.len() {
            return Err(err(format!(
                "vector {:?}: the value has {} windows, {} are expected",
                v.id,
                ws.len(),
                v.windows.len()
            )));
        }
        for (w, window) in ws.enumerate() {
            slots.push((r, w));
            tokens.extend(window.tokens(v.kind).iter().map(|&t| i64::from(t)));
        }
    }
    let mut failed: Vec<usize> = Vec::new();
    let mut first: Option<String> = None;
    for (chunk, toks) in slots
        .chunks(GOLDEN_BATCH)
        .zip(tokens.chunks(GOLDEN_BATCH * SEQUENCE_LENGTH))
    {
        let probs = session::run(session, toks, chunk.len()).map_err(err)?;
        for (row, &(r, w)) in chunk.iter().enumerate() {
            let v = &vectors[r];
            for (c, (&got, &want)) in probs[row * CLASS_COUNT..(row + 1) * CLASS_COUNT]
                .iter()
                .zip(&v.windows[w])
                .enumerate()
            {
                let got = f64::from(got);
                if !got.is_finite() || (got - want).abs() > GOLDEN_TOLERANCE {
                    if failed.last() != Some(&r) {
                        failed.push(r);
                    }
                    first.get_or_insert_with(|| {
                        format!(
                            "vector {:?} window {w} class {:?}: expected {want}, got {got:.6} (tolerance {GOLDEN_TOLERANCE})",
                            v.id, CLASSES[c]
                        )
                    });
                }
            }
        }
    }
    if let Some(first) = first {
        failed.dedup();
        let records = vectors.iter().filter(|v| !v.windows.is_empty()).count();
        return Err(err(format!(
            "{first}; {} of {records} vectors failed",
            failed.len()
        )));
    }
    Ok(slots.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_bounded_and_start_with_the_code() {
        let e = BundleError::new(Code::Tar, "é".repeat(600));
        let m = e.message();
        assert!(m.starts_with("bundle.tar: "));
        assert!(m.len() <= MAX_MESSAGE_BYTES);
        let c = e.into_config_error();
        assert_eq!(c.issues()[0].path, "/model");
    }

    #[test]
    fn codes_are_distinct() {
        let mut names: Vec<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Code::ALL.len());
    }
}
