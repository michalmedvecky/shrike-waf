//! When to try again (C10 "Reconnect"): full jitter, capped, with wider
//! windows for the first attempt after start and after a control plane
//! `1001` or `503`, and hourly retries for states that need the operator.

use std::time::Duration;

use super::Timings;

/// Why the next attempt waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The usual backoff.
    Backoff,
    /// `Retry-After`, then the usual backoff (`429`, `5xx` on enrolment).
    RetryAfter(Duration),
    /// The wider window after a control plane `1001` or a `503` on the
    /// upgrade, added to its `Retry-After` (zero for a close).
    Wide(Duration),
    /// `401` on the credential, `4001`, `426`, `4009`.
    Hourly,
}

/// The backoff state of one link thread.
#[derive(Debug)]
pub struct Backoff {
    t: Timings,
    /// Attempts since the last reset (`n` in C10).
    n: u32,
}

impl Backoff {
    /// A backoff at the start.
    pub fn new(t: Timings) -> Self {
        Backoff { t, n: 0 }
    }

    /// The wait before the first attempt after start.
    pub fn first(&self) -> Duration {
        jitter(self.t.first_window)
    }

    /// A link that stayed up for the cap resets the backoff.
    pub fn link_lasted(&mut self, up: Duration) {
        if up >= self.t.cap {
            self.n = 0;
        }
    }

    /// The wait before the next attempt.
    pub fn next(&mut self, why: Wait) -> Duration {
        match why {
            Wait::Hourly => self.t.hourly,
            Wait::Wide(after) => after.min(self.t.hourly) + jitter(self.t.wide_window),
            Wait::Backoff => self.step(),
            Wait::RetryAfter(after) => after.min(self.t.hourly) + self.step(),
        }
    }

    /// The window before attempt `n` is `min(cap, 2^n * base)`.
    pub fn window(&self) -> Duration {
        let factor = 1u32.checked_shl(self.n.min(31)).unwrap_or(u32::MAX);
        self.t.base.saturating_mul(factor).min(self.t.cap)
    }

    fn step(&mut self) -> Duration {
        let w = self.window();
        self.n = self.n.saturating_add(1);
        jitter(w)
    }
}

/// A uniformly random time in `[0, window]` from the system CSPRNG.
pub fn jitter(window: Duration) -> Duration {
    let ms = window.as_millis() as u64;
    if ms == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(super::credential::random_u64() % (ms + 1))
}

/// `Retry-After` in seconds (the only form the control plane sends); an
/// HTTP date or nonsense reads as absent.
pub fn retry_after(value: Option<&str>) -> Option<Duration> {
    let s = value?.trim();
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_double_up_to_the_cap() {
        let t = Timings::default();
        let mut b = Backoff::new(t);
        assert!(b.first() <= Duration::from_secs(1));
        let mut windows = Vec::new();
        for _ in 0..9 {
            windows.push(b.window().as_secs());
            let d = b.next(Wait::Backoff);
            assert!(d <= Duration::from_secs(60), "{d:?}");
        }
        assert_eq!(windows, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        // Up for less than the cap: no reset; for the cap: reset.
        b.link_lasted(Duration::from_secs(59));
        assert_eq!(b.window().as_secs(), 60);
        b.link_lasted(Duration::from_secs(60));
        assert_eq!(b.window().as_secs(), 1);
    }

    #[test]
    fn special_waits() {
        let mut b = Backoff::new(Timings::default());
        assert_eq!(b.next(Wait::Hourly), Duration::from_secs(3600));
        for _ in 0..50 {
            let d = b.next(Wait::Wide(Duration::from_secs(20)));
            assert!(
                d >= Duration::from_secs(20) && d <= Duration::from_secs(50),
                "{d:?}"
            );
        }
        // The wide window does not advance the backoff.
        assert_eq!(b.window().as_secs(), 1);
        let d = b.next(Wait::RetryAfter(Duration::from_secs(5)));
        assert!(
            d >= Duration::from_secs(5) && d <= Duration::from_secs(6),
            "{d:?}"
        );
        assert_eq!(b.window().as_secs(), 2);
        // A huge Retry-After is capped at an hour.
        assert!(
            b.next(Wait::RetryAfter(Duration::from_secs(1 << 40))) <= Duration::from_secs(3604)
        );
    }

    #[test]
    fn jitter_is_spread() {
        let w = Duration::from_millis(1000);
        let samples: Vec<_> = (0..200).map(|_| jitter(w)).collect();
        assert!(samples.iter().all(|d| *d <= w));
        assert!(samples.iter().any(|d| *d < Duration::from_millis(250)));
        assert!(samples.iter().any(|d| *d > Duration::from_millis(750)));
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn retry_after_seconds_only() {
        assert_eq!(retry_after(Some("20")), Some(Duration::from_secs(20)));
        assert_eq!(retry_after(Some(" 5 ")), Some(Duration::from_secs(5)));
        assert_eq!(retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(retry_after(Some("-1")), None);
        assert_eq!(retry_after(None), None);
    }
}
