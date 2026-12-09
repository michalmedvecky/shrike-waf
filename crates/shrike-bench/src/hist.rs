//! A log-linear latency histogram in the manner of HdrHistogram.
//!
//! Values are nanoseconds. Below 2048 ns every value has its own bucket;
//! above, each power of two is split into 1024 buckets, so a recorded value
//! is off by at most 1/1024 (about 0.1 %) of itself. Values from 2^40 ns
//! (about 18 minutes) up are clamped. One histogram takes 248 KiB; merging
//! adds bucket counts.

const SUB_BITS: u32 = 11;
const SUB: u64 = 1 << SUB_BITS;
const HALF: u64 = SUB / 2;
const MAX_VALUE: u64 = (1 << 40) - 1;
const LEN: usize = bucket(MAX_VALUE) + 1;

const fn bucket(v: u64) -> usize {
    if v < SUB {
        v as usize
    } else {
        let m = 63 - v.leading_zeros() - (SUB_BITS - 1);
        (m as u64 * HALF + (v >> m)) as usize
    }
}

/// Lowest value and width of bucket `i`.
fn bounds(i: usize) -> (u64, u64) {
    let i = i as u64;
    if i < SUB {
        (i, 1)
    } else {
        let m = i / HALF - 1;
        ((i - m * HALF) << m, 1 << m)
    }
}

/// Counts of nanosecond values.
#[derive(Clone)]
pub struct Histogram {
    counts: Vec<u64>,
    total: u64,
    sum: u128,
    min: u64,
    max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Histogram {
            counts: vec![0; LEN],
            total: 0,
            sum: 0,
            min: u64::MAX,
            max: 0,
        }
    }
}

impl Histogram {
    /// Records one value.
    pub fn record(&mut self, ns: u64) {
        let v = ns.min(MAX_VALUE);
        self.counts[bucket(v)] += 1;
        self.total += 1;
        self.sum += u128::from(v);
        self.min = self.min.min(v);
        self.max = self.max.max(v);
    }

    /// Adds every value of `other`.
    pub fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.counts.iter_mut().zip(&other.counts) {
            *a += b;
        }
        self.total += other.total;
        self.sum += other.sum;
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
    }

    /// Number of values recorded.
    pub fn len(&self) -> u64 {
        self.total
    }

    /// The value at quantile `q` (0 to 1): the middle of the bucket that
    /// holds the `ceil(q * len)`-th smallest value, within the exact
    /// minimum and maximum. 0 when empty.
    pub fn quantile(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let rank = ((q.clamp(0.0, 1.0) * self.total as f64).ceil() as u64).max(1);
        let mut seen = 0;
        for (i, &c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                let (lo, width) = bounds(i);
                return (lo + width / 2).clamp(self.min, self.max);
            }
        }
        self.max
    }

    /// Smallest value, 0 when empty.
    pub fn min(&self) -> u64 {
        if self.total == 0 { 0 } else { self.min }
    }

    /// Largest value.
    pub fn max(&self) -> u64 {
        self.max
    }

    /// Mean value, 0 when empty.
    pub fn mean(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.sum as f64 / self.total as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_contiguous_and_bounded() {
        let mut prev = 0;
        for v in [0, 1, 2047, 2048, 2049, 4095, 4096, 1 << 20, MAX_VALUE] {
            let i = bucket(v);
            assert!(i >= prev);
            prev = i;
            let (lo, width) = bounds(i);
            assert!(lo <= v && v < lo + width, "{v} not in [{lo}, {lo}+{width})");
            assert!(width as f64 <= (v.max(1) as f64) / 1000.0 || width == 1);
        }
        assert_eq!(bounds(bucket(2048)).0, 2048);
        assert_eq!(bounds(bucket(2047)).0 + 1, bounds(bucket(2048)).0);
        assert_eq!(LEN, 31744);
    }

    #[test]
    fn every_bucket_starts_where_the_last_ended() {
        for i in 1..LEN {
            let (lo, _) = bounds(i);
            let (plo, pw) = bounds(i - 1);
            assert_eq!(plo + pw, lo, "bucket {i}");
            assert_eq!(bucket(lo), i);
        }
    }

    #[test]
    fn quantiles() {
        let mut h = Histogram::default();
        assert_eq!(h.quantile(0.5), 0);
        for v in 1..=1000u64 {
            h.record(v * 1000);
        }
        let near = |a: u64, b: u64| (a as f64 - b as f64).abs() <= b as f64 / 1000.0;
        assert!(near(h.quantile(0.5), 500_000), "{}", h.quantile(0.5));
        assert!(near(h.quantile(0.99), 990_000), "{}", h.quantile(0.99));
        assert_eq!(h.quantile(1.0), 1_000_000);
        assert_eq!(h.quantile(0.0), 1000);
        assert_eq!(h.min(), 1000);
        assert_eq!(h.len(), 1000);
        assert!((h.mean() - 500_500.0).abs() < 1e-6);
    }

    #[test]
    fn merge_and_clamp() {
        let mut a = Histogram::default();
        let mut b = Histogram::default();
        a.record(10);
        b.record(u64::MAX);
        a.merge(&b);
        assert_eq!(a.len(), 2);
        assert_eq!(a.max(), MAX_VALUE);
        assert_eq!(a.quantile(0.5), 10);
    }
}
