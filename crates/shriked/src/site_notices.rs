//! Log lines for requests whose site name has no Site of its own (#63 M3):
//!
//! - when they fall back to Site `default`: `info`, once per name;
//! - when there is no Site `default` either (the request is allowed
//!   uninspected): `warn`, once per name per minute.
//!
//! The request path checks a name with one lock-free map read; only a
//! line that is due takes a lock. At most [`MAX_NAMES`] names of at most
//! [`MAX_NAME_BYTES`] bytes are remembered per kind of line, so memory and
//! log volume stay bounded whatever names connectors send. Every
//! activation starts over ([`SiteNotices::reset`]), so the bound and the
//! once-per-name state hold per configuration.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use shrike_core::pipeline::DEFAULT_SITE;

/// Names remembered per kind of line; further names are not logged.
pub const MAX_NAMES: usize = 1024;
/// Longer names are cut (a Site name is an RFC 1123 label, at most 63).
pub const MAX_NAME_BYTES: usize = 64;
/// How often the `warn` for one unknown name repeats.
pub const WARN_EVERY: Duration = Duration::from_secs(60);

/// See the module docs.
#[derive(Debug, Default)]
pub(crate) struct SiteNotices {
    fallback: Notices,
    unknown: Notices,
}

impl SiteNotices {
    /// Forgets every name: called when a configuration is activated.
    pub fn reset(&self) {
        self.fallback.reset();
        self.unknown.reset();
    }

    /// A request for `name` runs on Site `default`.
    pub fn fallback(&self, name: &str) {
        let name = cut(name);
        if self.fallback.due(name, Instant::now(), None) {
            tracing::info!(
                site = name,
                "site does not exist; using Site \"{DEFAULT_SITE}\""
            );
        }
    }

    /// A request for `name` resolved to no Site and was allowed.
    pub fn unknown(&self, name: &str) {
        let name = cut(name);
        if self.unknown.due(name, Instant::now(), Some(WARN_EVERY)) {
            tracing::warn!(
                site = name,
                "site does not exist and there is no Site \"{DEFAULT_SITE}\"; its requests are allowed uninspected (create Site \"{DEFAULT_SITE}\" or fix shrike_site)"
            );
        }
    }
}

fn cut(name: &str) -> &str {
    &name[..name.floor_char_boundary(MAX_NAME_BYTES)]
}

/// When each name was last logged.
#[derive(Debug, Default)]
struct Notices {
    seen: ArcSwap<HashMap<Box<str>, Instant>>,
    write: Mutex<()>,
    full: AtomicBool,
}

impl Notices {
    fn reset(&self) {
        let _write = self.write.lock().unwrap_or_else(|e| e.into_inner());
        self.seen.store(Arc::default());
        self.full.store(false, Ordering::Relaxed);
    }

    /// Whether to log for `name` at `now`: it was never logged, or (with
    /// `every`) it was last logged at least `every` ago. Records it if so.
    fn due(&self, name: &str, now: Instant, every: Option<Duration>) -> bool {
        let due = |seen: &HashMap<Box<str>, Instant>| match seen.get(name) {
            Some(t) => every.is_some_and(|e| now.saturating_duration_since(*t) >= e),
            None if seen.len() < MAX_NAMES => true,
            None => {
                if !self.full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "more than {MAX_NAMES} site names without a Site of their own; further names are not logged"
                    );
                }
                false
            }
        };
        if !due(&self.seen.load()) {
            return false;
        }
        let _write = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let seen = self.seen.load();
        if !due(&seen) {
            return false;
        }
        let mut next = HashMap::clone(&seen);
        next.insert(name.into(), now);
        self.seen.store(Arc::new(next));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_per_name_or_once_per_interval() {
        let n = Notices::default();
        let t0 = Instant::now();
        assert!(n.due("shop", t0, None));
        assert!(!n.due("shop", t0 + Duration::from_secs(3600), None));
        assert!(n.due("blog", t0, None));

        let n = Notices::default();
        assert!(n.due("shop", t0, Some(WARN_EVERY)));
        assert!(!n.due("shop", t0 + Duration::from_secs(59), Some(WARN_EVERY)));
        assert!(n.due("shop", t0 + WARN_EVERY, Some(WARN_EVERY)));
        assert!(!n.due("shop", t0 + WARN_EVERY, Some(WARN_EVERY)));
    }

    #[test]
    fn names_are_bounded() {
        let n = Notices::default();
        let t0 = Instant::now();
        for i in 0..MAX_NAMES {
            assert!(n.due(&format!("s{i}"), t0, None));
        }
        assert!(!n.due("one-more", t0, None));
        assert!(n.full.load(Ordering::Relaxed));
        assert_eq!(n.seen.load().len(), MAX_NAMES);
        assert_eq!(cut(&"a".repeat(300)).len(), MAX_NAME_BYTES);
        assert_eq!(cut("é".repeat(40).as_str()).len(), MAX_NAME_BYTES);
    }

    #[test]
    fn reset_forgets_names_and_the_cap() {
        let n = SiteNotices::default();
        let t0 = Instant::now();
        assert!(n.fallback.due("shop", t0, None));
        for i in 0..MAX_NAMES {
            n.unknown.due(&format!("s{i}"), t0, Some(WARN_EVERY));
        }
        assert!(!n.unknown.due("one-more", t0, Some(WARN_EVERY)));
        n.reset();
        assert!(n.fallback.due("shop", t0, None));
        assert!(n.unknown.due("one-more", t0, Some(WARN_EVERY)));
        assert!(!n.unknown.full.load(Ordering::Relaxed));
        assert_eq!(n.unknown.seen.load().len(), 1);
    }

    /// The cost on the request path of a name already logged. Run with
    /// `cargo test -p shriked --release --lib site_notices::tests::bench -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark; run in release mode"]
    fn bench() {
        const N: u32 = 2_000_000;
        let n = SiteNotices::default();
        n.fallback("shop");
        let run = |n: &SiteNotices| {
            let t = Instant::now();
            for _ in 0..N {
                n.fallback(std::hint::black_box("shop"));
            }
            t.elapsed().as_nanos() as f64 / f64::from(N)
        };
        println!("fallback, logged name, 1 thread: {:.1} ns", run(&n));
        let per = std::thread::scope(|s| {
            let hs: Vec<_> = (0..4).map(|_| s.spawn(|| run(&n))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum::<f64>() / 4.0
        });
        println!("fallback, logged name, 4 threads: {per:.1} ns per call per thread");
    }
}
