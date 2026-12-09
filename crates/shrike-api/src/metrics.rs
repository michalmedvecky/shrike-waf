//! Metrics (spec 6.8, contract C8): a registry of series and the
//! Prometheus text exposition format 0.0.4.
//!
//! The registry holds every series weakly. A series lives while somebody
//! holds its handle: the daemon's per-site handles, an engine instance's
//! handles (contract C1 "Metrics lifecycle"). When the last handle is
//! dropped, the series disappears from `/metrics`; registering the same
//! name and labels again while a handle is alive returns that handle, so a
//! rebuilt engine instance continues the series of the instance it
//! replaces.
//!
//! Updates are relaxed atomics, without locks or lookups; registration and
//! rendering take one mutex.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use shrike_core::{Counter, Gauge, Histogram, MetricsError, MetricsRegistry};

/// The duration buckets of C8, in seconds (50 µs to 100 ms).
pub const DURATION_BUCKETS: [f64; 11] = [
    0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1,
];

/// The media type of the text format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// A metric type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// Only goes up.
    Counter,
    /// Goes up and down.
    Gauge,
    /// Observations counted into buckets.
    Histogram,
}

impl Type {
    fn as_str(self) -> &'static str {
        match self {
            Type::Counter => "counter",
            Type::Gauge => "gauge",
            Type::Histogram => "histogram",
        }
    }
}

/// A counter series.
#[derive(Debug, Default)]
pub struct CounterSeries(AtomicU64);

impl CounterSeries {
    /// Adds one.
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `n`.
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    /// The value.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Counter for CounterSeries {
    fn inc_by(&self, value: u64) {
        self.add(value);
    }
}

/// A gauge series.
#[derive(Debug, Default)]
pub struct GaugeSeries(AtomicU64);

impl GaugeSeries {
    /// The value.
    pub fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }
}

impl Gauge for GaugeSeries {
    fn set(&self, value: f64) {
        self.0.store(value.to_bits(), Ordering::Relaxed);
    }
}

/// A histogram series.
#[derive(Debug)]
pub struct HistogramSeries {
    bounds: Box<[f64]>,
    /// One count per bound, then one for `+Inf`; not cumulative.
    counts: Box<[AtomicU64]>,
    sum: AtomicU64,
}

impl HistogramSeries {
    /// A series with bucket upper bounds `bounds` (increasing), in no
    /// registry. [`Registry::histogram`] registers one.
    pub fn new(bounds: &[f64]) -> Self {
        HistogramSeries {
            bounds: bounds.into(),
            counts: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            sum: AtomicU64::new(0f64.to_bits()),
        }
    }

    /// Records one observation.
    pub fn record(&self, value: f64) {
        if value.is_nan() {
            return;
        }
        let i = self
            .bounds
            .iter()
            .position(|b| value <= *b)
            .unwrap_or(self.bounds.len());
        self.counts[i].fetch_add(1, Ordering::Relaxed);
        let mut old = self.sum.load(Ordering::Relaxed);
        loop {
            let new = (f64::from_bits(old) + value).to_bits();
            match self
                .sum
                .compare_exchange_weak(old, new, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(cur) => old = cur,
            }
        }
    }

    /// The number of observations.
    pub fn count(&self) -> u64 {
        self.counts.iter().map(|c| c.load(Ordering::Relaxed)).sum()
    }
}

impl Histogram for HistogramSeries {
    fn observe(&self, value: f64) {
        self.record(value);
    }
}

#[derive(Debug, Clone)]
enum WeakSeries {
    Counter(Weak<CounterSeries>),
    Gauge(Weak<GaugeSeries>),
    Histogram(Weak<HistogramSeries>),
}

enum LiveSeries {
    Counter(Arc<CounterSeries>),
    Gauge(Arc<GaugeSeries>),
    Histogram(Arc<HistogramSeries>),
}

impl WeakSeries {
    fn upgrade(&self) -> Option<LiveSeries> {
        match self {
            WeakSeries::Counter(w) => w.upgrade().map(LiveSeries::Counter),
            WeakSeries::Gauge(w) => w.upgrade().map(LiveSeries::Gauge),
            WeakSeries::Histogram(w) => w.upgrade().map(LiveSeries::Histogram),
        }
    }

    fn is_dead(&self) -> bool {
        match self {
            WeakSeries::Counter(w) => w.strong_count() == 0,
            WeakSeries::Gauge(w) => w.strong_count() == 0,
            WeakSeries::Histogram(w) => w.strong_count() == 0,
        }
    }
}

#[derive(Debug)]
struct Family {
    help: String,
    kind: Type,
    labels: Vec<String>,
    buckets: Vec<f64>,
    series: Vec<(Vec<String>, WeakSeries)>,
}

/// All registered series. See the module docs.
#[derive(Debug, Default)]
pub struct Registry {
    families: Mutex<BTreeMap<String, Family>>,
}

fn is_metric_name(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_' || c == b':')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b':')
}

fn is_label_name(s: &str) -> bool {
    let mut b = s.bytes();
    !s.starts_with("__")
        && matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Registry::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Family>> {
        self.families.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registers (or finds) a counter series.
    pub fn counter(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<CounterSeries>, MetricsError> {
        match self.register(name, help, labels, Type::Counter, &[])? {
            LiveSeries::Counter(c) => Ok(c),
            _ => unreachable!("the family type was checked"),
        }
    }

    /// Registers (or finds) a gauge series.
    pub fn gauge(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<GaugeSeries>, MetricsError> {
        match self.register(name, help, labels, Type::Gauge, &[])? {
            LiveSeries::Gauge(g) => Ok(g),
            _ => unreachable!("the family type was checked"),
        }
    }

    /// Registers (or finds) a histogram series with bucket upper bounds
    /// `buckets`, in increasing order.
    pub fn histogram(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        buckets: &[f64],
    ) -> Result<Arc<HistogramSeries>, MetricsError> {
        match self.register(name, help, labels, Type::Histogram, buckets)? {
            LiveSeries::Histogram(h) => Ok(h),
            _ => unreachable!("the family type was checked"),
        }
    }

    fn register(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        kind: Type,
        buckets: &[f64],
    ) -> Result<LiveSeries, MetricsError> {
        if !is_metric_name(name) {
            return Err(MetricsError::new(format!(
                "metric name {name:?} is not a valid Prometheus name"
            )));
        }
        for (i, (l, _)) in labels.iter().enumerate() {
            if !is_label_name(l) || (kind == Type::Histogram && *l == "le") {
                return Err(MetricsError::new(format!(
                    "label name {l:?} of metric {name} is not valid"
                )));
            }
            if labels[..i].iter().any(|(m, _)| m == l) {
                return Err(MetricsError::new(format!(
                    "label {l} of metric {name} is given twice"
                )));
            }
        }
        if kind == Type::Histogram
            && (buckets.is_empty()
                || buckets.iter().any(|b| !b.is_finite())
                || buckets.windows(2).any(|w| w[0] >= w[1]))
        {
            return Err(MetricsError::new(format!(
                "buckets of histogram {name} must be finite and increasing"
            )));
        }
        let names: Vec<String> = labels.iter().map(|(l, _)| (*l).to_owned()).collect();
        let values: Vec<String> = labels.iter().map(|(_, v)| (*v).to_owned()).collect();
        let mut families = self.lock();
        let family = families.entry(name.to_owned()).or_insert_with(|| Family {
            help: help.to_owned(),
            kind,
            labels: names.clone(),
            buckets: buckets.to_vec(),
            series: Vec::new(),
        });
        if family.kind != kind {
            return Err(MetricsError::new(format!(
                "metric {name} is already registered as a {}",
                family.kind.as_str()
            )));
        }
        if family.help != help || family.labels != names || family.buckets != buckets {
            return Err(MetricsError::new(format!(
                "metric {name} is already registered with another help text, label names or buckets"
            )));
        }
        family.series.retain(|(_, s)| !s.is_dead());
        if let Some(live) = family
            .series
            .iter()
            .find(|(v, _)| *v == values)
            .and_then(|(_, s)| s.upgrade())
        {
            return Ok(live);
        }
        let (live, weak) = match kind {
            Type::Counter => {
                let a = Arc::new(CounterSeries::default());
                let w = WeakSeries::Counter(Arc::downgrade(&a));
                (LiveSeries::Counter(a), w)
            }
            Type::Gauge => {
                let a = Arc::new(GaugeSeries::default());
                let w = WeakSeries::Gauge(Arc::downgrade(&a));
                (LiveSeries::Gauge(a), w)
            }
            Type::Histogram => {
                let a = Arc::new(HistogramSeries::new(buckets));
                let w = WeakSeries::Histogram(Arc::downgrade(&a));
                (LiveSeries::Histogram(a), w)
            }
        };
        family.series.push((values, weak));
        Ok(live)
    }

    /// Writes every live series to `enc`, families by name, series by
    /// label values. Families without a live series are left out.
    pub fn encode(&self, enc: &mut Encoder) {
        let mut families = self.lock();
        families.retain(|_, f| {
            f.series.retain(|(_, s)| !s.is_dead());
            !f.series.is_empty()
        });
        for (name, f) in families.iter() {
            let mut live: Vec<(&Vec<String>, LiveSeries)> = f
                .series
                .iter()
                .filter_map(|(v, s)| s.upgrade().map(|l| (v, l)))
                .collect();
            if live.is_empty() {
                continue;
            }
            live.sort_by(|a, b| a.0.cmp(b.0));
            enc.family(name, &f.help, f.kind);
            for (values, s) in live {
                let labels: Vec<(&str, &str)> = f
                    .labels
                    .iter()
                    .map(String::as_str)
                    .zip(values.iter().map(String::as_str))
                    .collect();
                match s {
                    LiveSeries::Counter(c) => enc.sample(name, &labels, c.get() as f64),
                    LiveSeries::Gauge(g) => enc.sample(name, &labels, g.get()),
                    LiveSeries::Histogram(h) => enc.histogram_series(name, &labels, &h),
                }
            }
        }
    }
}

/// The registry handed to one engine build (contract C1): names must start
/// with `shrike_<kind>_`, and the label `config` with the config name is
/// added to every series.
#[derive(Debug, Clone)]
pub struct EngineMetrics {
    registry: Arc<Registry>,
    kind: String,
    config: String,
}

impl EngineMetrics {
    /// The registry for engine config `config` of kind `kind`.
    pub fn new(registry: Arc<Registry>, kind: &str, config: &str) -> Self {
        EngineMetrics {
            registry,
            kind: kind.to_owned(),
            config: config.to_owned(),
        }
    }

    fn labels<'a>(
        &'a self,
        name: &str,
        labels: &[(&'a str, &'a str)],
    ) -> Result<Vec<(&'a str, &'a str)>, MetricsError> {
        let prefix = format!("shrike_{}_", self.kind);
        if !name.starts_with(&prefix) || name.len() == prefix.len() {
            return Err(MetricsError::new(format!(
                "metric {name} of engine {} must start with {prefix}",
                self.kind
            )));
        }
        if labels.iter().any(|(l, _)| *l == "config") {
            return Err(MetricsError::new(format!(
                "metric {name}: the label config is added by the daemon"
            )));
        }
        let mut all = Vec::with_capacity(labels.len() + 1);
        all.push(("config", self.config.as_str()));
        all.extend_from_slice(labels);
        Ok(all)
    }
}

impl MetricsRegistry for EngineMetrics {
    fn counter(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<dyn Counter>, MetricsError> {
        let all = self.labels(name, labels)?;
        Ok(self.registry.counter(name, help, &all)?)
    }

    fn gauge(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<dyn Gauge>, MetricsError> {
        let all = self.labels(name, labels)?;
        Ok(self.registry.gauge(name, help, &all)?)
    }

    fn histogram(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        buckets: &[f64],
    ) -> Result<Arc<dyn Histogram>, MetricsError> {
        let all = self.labels(name, labels)?;
        Ok(self.registry.histogram(name, help, &all, buckets)?)
    }
}

/// Writes the Prometheus text format, version 0.0.4.
#[derive(Debug, Default)]
pub struct Encoder {
    out: String,
}

fn escape_label(v: &str, out: &mut String) {
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

fn format_value(v: f64, out: &mut String) {
    if v.is_nan() {
        out.push_str("NaN");
    } else if v == f64::INFINITY {
        out.push_str("+Inf");
    } else if v == f64::NEG_INFINITY {
        out.push_str("-Inf");
    } else {
        let _ = write!(out, "{v}");
    }
}

impl Encoder {
    /// An empty output.
    pub fn new() -> Self {
        Encoder::default()
    }

    /// Starts a family: its `# HELP` and `# TYPE` lines.
    pub fn family(&mut self, name: &str, help: &str, kind: Type) {
        let help = help.replace('\\', "\\\\").replace('\n', "\\n");
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {}", kind.as_str());
    }

    /// One sample line.
    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.out.push_str(name);
        if !labels.is_empty() {
            self.out.push('{');
            for (i, (l, v)) in labels.iter().enumerate() {
                if i > 0 {
                    self.out.push(',');
                }
                self.out.push_str(l);
                self.out.push_str("=\"");
                escape_label(v, &mut self.out);
                self.out.push('"');
            }
            self.out.push('}');
        }
        self.out.push(' ');
        format_value(value, &mut self.out);
        self.out.push('\n');
    }

    fn histogram_series(&mut self, name: &str, labels: &[(&str, &str)], h: &HistogramSeries) {
        let counts: Vec<u64> = h.counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        let bucket = format!("{name}_bucket");
        let mut cumulative = 0u64;
        let mut le = String::new();
        for (i, count) in counts.iter().enumerate() {
            cumulative += count;
            le.clear();
            match h.bounds.get(i) {
                Some(b) => format_value(*b, &mut le),
                None => le.push_str("+Inf"),
            }
            let mut with_le = labels.to_vec();
            with_le.push(("le", &le));
            self.sample(&bucket, &with_le, cumulative as f64);
        }
        self.sample(
            &format!("{name}_sum"),
            labels,
            f64::from_bits(h.sum.load(Ordering::Relaxed)),
        );
        self.sample(&format!("{name}_count"), labels, cumulative as f64);
    }

    /// The text written so far.
    pub fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_live_while_a_handle_does() {
        let r = Registry::new();
        let a = r.counter("shrike_x_total", "X.", &[("site", "a")]).unwrap();
        a.add(3);
        // The same series again: the same handle and value.
        let a2 = r.counter("shrike_x_total", "X.", &[("site", "a")]).unwrap();
        assert!(Arc::ptr_eq(&a, &a2));
        let mut enc = Encoder::new();
        r.encode(&mut enc);
        assert_eq!(
            enc.finish(),
            "# HELP shrike_x_total X.\n# TYPE shrike_x_total counter\nshrike_x_total{site=\"a\"} 3\n"
        );
        drop((a, a2));
        let mut enc = Encoder::new();
        r.encode(&mut enc);
        assert_eq!(enc.finish(), "");
        // Back from zero, as Prometheus expects after a reset.
        let a = r.counter("shrike_x_total", "X.", &[("site", "a")]).unwrap();
        assert_eq!(a.get(), 0);
    }

    #[test]
    fn clashes_are_errors() {
        let r = Registry::new();
        let _c = r.counter("shrike_x_total", "X.", &[("site", "a")]).unwrap();
        assert!(r.gauge("shrike_x_total", "X.", &[("site", "a")]).is_err());
        assert!(r.counter("shrike_x_total", "Y.", &[("site", "a")]).is_err());
        assert!(
            r.counter("shrike_x_total", "X.", &[("other", "a")])
                .is_err()
        );
        assert!(r.counter("bad name", "X.", &[]).is_err());
        assert!(r.counter("shrike_y", "X.", &[("__x", "a")]).is_err());
        assert!(
            r.counter("shrike_y", "X.", &[("a", "1"), ("a", "2")])
                .is_err()
        );
        assert!(
            r.histogram("shrike_h", "H.", &[("le", "1")], &DURATION_BUCKETS)
                .is_err()
        );
        assert!(r.histogram("shrike_h", "H.", &[], &[0.2, 0.1]).is_err());
    }

    #[test]
    fn histogram_text() {
        let r = Registry::new();
        let h = r
            .histogram("shrike_d_seconds", "D.", &[("site", "a")], &[0.1, 1.0])
            .unwrap();
        h.observe(0.25);
        h.observe(0.5);
        h.observe(7.0);
        let mut enc = Encoder::new();
        r.encode(&mut enc);
        assert_eq!(
            enc.finish(),
            "# HELP shrike_d_seconds D.\n# TYPE shrike_d_seconds histogram\n\
             shrike_d_seconds_bucket{site=\"a\",le=\"0.1\"} 0\n\
             shrike_d_seconds_bucket{site=\"a\",le=\"1\"} 2\n\
             shrike_d_seconds_bucket{site=\"a\",le=\"+Inf\"} 3\n\
             shrike_d_seconds_sum{site=\"a\"} 7.75\n\
             shrike_d_seconds_count{site=\"a\"} 3\n"
        );
    }

    #[test]
    fn labels_and_help_are_escaped() {
        let mut enc = Encoder::new();
        enc.family("m", "a\\b\nc", Type::Gauge);
        enc.sample("m", &[("l", "x\"y\\z\nw")], f64::INFINITY);
        assert_eq!(
            enc.finish(),
            "# HELP m a\\\\b\\nc\n# TYPE m gauge\nm{l=\"x\\\"y\\\\z\\nw\"} +Inf\n"
        );
    }

    #[test]
    fn engine_metrics_are_scoped() {
        let r = Arc::new(Registry::new());
        let m = EngineMetrics::new(Arc::clone(&r), "ml", "ml-default");
        let c = m
            .counter("shrike_ml_fields_total", "F.", &[("outcome", "scored")])
            .unwrap();
        c.inc();
        assert!(m.counter("shrike_noop_x_total", "X.", &[]).is_err());
        assert!(m.counter("shrike_ml_", "X.", &[]).is_err());
        assert!(
            m.counter("shrike_ml_y_total", "Y.", &[("config", "x")])
                .is_err()
        );
        let mut enc = Encoder::new();
        r.encode(&mut enc);
        assert!(
            enc.finish()
                .contains("shrike_ml_fields_total{config=\"ml-default\",outcome=\"scored\"} 1\n")
        );
    }
}
