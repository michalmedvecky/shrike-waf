//! The synthetic P5 request set of spec 11.4 (dev-docs/bench.md, "The P5
//! request set"): requests that each need the full 32 windows.
//!
//! Each request is `GET /p5?a=V&b=V&c=V&d=V` with no headers. Every value
//! is 1,450 random ASCII letters and digits: no attack payload, nothing
//! to percent-decode, longer than the 256 bytes the prefilter's value rule
//! clears, and 8 windows long (the most a field uses). The path is plain,
//! which prefilter version 2 clears, and the names are single letters, so
//! the windows add up to exactly 32. The set is synthetic, so it may sit on
//! any bench host (AGENTS.md principle 5).
//!
//! Every request is checked with the code the engine uses before it is
//! written: shrike-core's normaliser, the prefilter of the chosen version
//! and the window count, with the `Host` header the load generator sends.
//! A set that would not need 32 windows is an error, not a file.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

use serde_json::json;
use shrike_core::normaliser::normalise;
use shrike_core::transaction::{Header, HttpVersion, Request};
use shrike_core::window::windows;
use shrike_core::{BodyState, Bytes, Prefilter};

/// Windows every P5 request must use (`max_windows`, spec 9.1).
pub const WINDOWS: usize = 32;
/// Bytes of each query value: 8 windows (dev-docs/bench.md allows 1,409 to
/// 1,600).
const VALUE_BYTES: usize = 1_450;
const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// SplitMix64: a small, fixed generator, so one seed gives one set on every
/// machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The next request target from `rng`.
fn target(rng: &mut Rng) -> String {
    let mut t = String::from("/p5?");
    for (i, name) in ["a", "b", "c", "d"].iter().enumerate() {
        if i > 0 {
            t.push('&');
        }
        t.push_str(name);
        t.push('=');
        for _ in 0..VALUE_BYTES {
            t.push(ALNUM[(rng.next() % ALNUM.len() as u64) as usize] as char);
        }
    }
    t
}

/// The windows the ML engine would score for `target` under `prefilter`,
/// with the `Host` header `host` (what the load generator sends), and the
/// decoded values of the scored fields.
fn scored(target: &str, host: &str, prefilter: Prefilter) -> (usize, Vec<Bytes>) {
    let mut r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    r.headers.push(Header {
        name: Bytes::from_static(b"Host"),
        value: Bytes::copy_from_slice(host.as_bytes()),
    });
    let view = normalise(&r, &Bytes::new(), BodyState::Complete);
    let mut total = 0;
    let mut values = Vec::new();
    for f in view.fields() {
        if prefilter.clears(f.kind, &f.decoded) {
            continue;
        }
        total += windows(&f.decoded).len();
        values.push(f.decoded.clone());
    }
    (total, values)
}

/// Writes `count` requests to `out`, one JSON object per line (the
/// `ml-replay` request format), and returns their number of distinct
/// scored values. Errors if any request would not use exactly 32 windows
/// or if a scored value repeats (the engine's cache would answer it).
pub fn write(
    out: &Path,
    count: usize,
    seed: u64,
    host: &str,
    prefilter: Prefilter,
) -> Result<usize, String> {
    // Written beside `out` and renamed into place at the end: a set that
    // fails a check leaves no file behind.
    let mut name = out.as_os_str().to_owned();
    name.push(".partial");
    let tmp = std::path::PathBuf::from(name);
    let r = write_to(&tmp, count, seed, host, prefilter);
    match r {
        Ok(_) => std::fs::rename(&tmp, out).map_err(|e| format!("{}: {e}", out.display()))?,
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    r
}

fn write_to(
    out: &Path,
    count: usize,
    seed: u64,
    host: &str,
    prefilter: Prefilter,
) -> Result<usize, String> {
    let mut rng = Rng(seed);
    let mut seen: HashSet<Bytes> = HashSet::new();
    let file = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut w = std::io::BufWriter::new(file);
    for n in 0..count {
        let t = target(&mut rng);
        let (total, values) = scored(&t, host, prefilter);
        if total != WINDOWS {
            return Err(format!(
                "request {n} would use {total} windows under prefilter version {}, not {WINDOWS}",
                prefilter.version()
            ));
        }
        for v in values {
            if !seen.insert(v) {
                return Err(format!("request {n} repeats a scored value"));
            }
        }
        let line = json!({"method": "GET", "target": t, "headers": []});
        writeln!(w, "{line}").map_err(|e| format!("{}: {e}", out.display()))?;
    }
    w.flush().map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(seen.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_request_needs_32_windows_under_version_2() {
        let mut rng = Rng(1);
        for _ in 0..20 {
            let (total, values) = scored(&target(&mut rng), "bench.test", Prefilter::V2);
            assert_eq!((total, values.len()), (WINDOWS, 4));
        }
    }

    #[test]
    fn version_1_also_scores_the_path_and_is_refused() {
        let dir = std::env::temp_dir().join(format!("p5-{}", std::process::id()));
        let e = write(&dir, 1, 1, "bench.test", Prefilter::V1).unwrap_err();
        assert!(e.contains("not 32"), "{e}");
        // Nothing is left behind, not even the partial file.
        assert!(!dir.exists());
        let mut partial = dir.as_os_str().to_owned();
        partial.push(".partial");
        assert!(!std::path::PathBuf::from(partial).exists());
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn the_set_is_distinct_and_fixed_by_its_seed() {
        let a = std::env::temp_dir().join(format!("p5a-{}", std::process::id()));
        let b = std::env::temp_dir().join(format!("p5b-{}", std::process::id()));
        assert_eq!(write(&a, 50, 7, "bench.test", Prefilter::V2).unwrap(), 200);
        write(&b, 50, 7, "bench.test", Prefilter::V2).unwrap();
        let (ta, tb) = (std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
        assert_eq!(ta, tb);
        assert_eq!(
            ta.split(|&c| c == b'\n').filter(|l| !l.is_empty()).count(),
            50
        );
        let _ = (std::fs::remove_file(&a), std::fs::remove_file(&b));
    }
}
