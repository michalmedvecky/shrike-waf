//! JSON logging (spec 6.9, conventions "Logs") and the panic hook.
//!
//! Every log line is one JSON object: `time`, `level`, `msg`, then the
//! fields of the enclosing spans (outermost first) and of the event. Engines
//! log through the span in their `EngineDeps`, so their lines carry `config`
//! and `engine`.
//!
//! Request payloads never appear in logs: the daemon logs no request data
//! at all, and the core types print only lengths in `Debug` (contract C1).
//! The level is fixed at `info`; `trace` is never enabled.

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

/// The most verbose level written.
const MAX_LEVEL: Level = Level::INFO;

/// Installs the JSON logger as the global `tracing` subscriber. Does nothing
/// if a subscriber is already installed (tests start several daemons).
pub fn init() {
    let subscriber = tracing_subscriber::registry().with(JsonLayer);
    let _ = tracing::subscriber::set_global_default(subscriber);
}

/// Formats `t` as RFC 3339 in UTC with milliseconds, such as
/// `2026-12-02T10:15:30.123Z` (conventions "Units and time").
pub fn format_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let millis = d.subsec_millis();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, day) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

/// Writes one line to standard output. A failed write is ignored: logging
/// must never take the daemon down.
fn write_line(obj: &Map<String, Value>) {
    let mut line = line_bytes(obj);
    line.push(b'\n');
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&line);
    let _ = out.flush();
}

/// The JSON object with `time`, `level` and `msg` first, then the other
/// fields by name.
fn line_bytes(obj: &Map<String, Value>) -> Vec<u8> {
    const FIRST: [&str; 3] = ["time", "level", "msg"];
    let keys = FIRST
        .iter()
        .copied()
        .filter(|k| obj.contains_key(*k))
        .chain(
            obj.keys()
                .map(String::as_str)
                .filter(|k| !FIRST.contains(k)),
        );
    let mut line = Vec::with_capacity(256);
    line.push(b'{');
    for (i, key) in keys.enumerate() {
        if i > 0 {
            line.push(b',');
        }
        // Writing to a Vec cannot fail, and keys and values always serialize.
        let _ = serde_json::to_writer(&mut line, key);
        line.push(b':');
        let _ = serde_json::to_writer(&mut line, &obj[key]);
    }
    line.push(b'}');
    line
}

fn level_name(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "error",
        Level::WARN => "warn",
        Level::INFO => "info",
        Level::DEBUG => "debug",
        Level::TRACE => "trace",
    }
}

/// Fields recorded on a span, kept in its extensions.
struct SpanFields(Vec<(&'static str, Value)>);

#[derive(Default)]
struct Collect {
    msg: Option<String>,
    fields: Vec<(&'static str, Value)>,
}

impl Visit for Collect {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::from(value));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::from(value));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::from(value));
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, Value::from(value));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, Value::from(format!("{value:?}")));
    }
}

impl Collect {
    fn put(&mut self, field: &Field, value: Value) {
        if field.name() == "message" {
            self.msg = Some(match value {
                Value::String(s) => s,
                other => other.to_string(),
            });
        } else {
            self.fields.push((field.name(), value));
        }
    }
}

struct JsonLayer;

impl<S> Layer<S> for JsonLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn enabled(&self, metadata: &Metadata<'_>, _: Context<'_, S>) -> bool {
        *metadata.level() <= MAX_LEVEL
    }

    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut c = Collect::default();
        attrs.record(&mut c);
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(SpanFields(c.fields));
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut c = Collect::default();
        values.record(&mut c);
        if let Some(span) = ctx.span(id) {
            let mut ext = span.extensions_mut();
            if let Some(fields) = ext.get_mut::<SpanFields>() {
                fields.0.extend(c.fields);
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut c = Collect::default();
        event.record(&mut c);
        let mut obj = Map::new();
        obj.insert("time".into(), format_time(SystemTime::now()).into());
        obj.insert("level".into(), level_name(event.metadata().level()).into());
        obj.insert("msg".into(), c.msg.unwrap_or_default().into());
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(fields) = span.extensions().get::<SpanFields>() {
                    for (k, v) in &fields.0 {
                        obj.insert((*k).to_owned(), v.clone());
                    }
                }
            }
        }
        for (k, v) in c.fields {
            obj.insert(k.to_owned(), v);
        }
        write_line(&obj);
    }
}

/// Panic log lines written in the current second, and the second.
static PANIC_SECOND: AtomicU64 = AtomicU64::new(0);
static PANIC_COUNT: AtomicU32 = AtomicU32::new(0);
static PANIC_SUPPRESSED: AtomicU64 = AtomicU64::new(0);
/// At most this many panic lines per second; the rest are counted and the
/// count is reported on the next line. An engine that panics on every
/// request (failure case 7 of spec 11.2) must not flood the journal.
const PANIC_LINES_PER_SECOND: u32 = 10;

/// Replaces the default panic hook, which prints the panic message to
/// standard error, with one that logs a JSON line at level `error`.
///
/// The line names the source location and the thread, never the panic
/// message: an engine may format request data into it (spec 6.9). The
/// pipeline catches engine panics (they become `engine_error`); this hook
/// only reports them.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let now = SystemTime::now();
        let second = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if PANIC_SECOND.swap(second, Ordering::Relaxed) != second {
            PANIC_COUNT.store(0, Ordering::Relaxed);
        }
        if PANIC_COUNT.fetch_add(1, Ordering::Relaxed) >= PANIC_LINES_PER_SECOND {
            PANIC_SUPPRESSED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut obj = Map::new();
        obj.insert("time".into(), format_time(now).into());
        obj.insert("level".into(), "error".into());
        obj.insert("msg".into(), "panic caught".into());
        if let Some(loc) = info.location() {
            obj.insert(
                "location".into(),
                format!("{}:{}", loc.file(), loc.line()).into(),
            );
        }
        if let Some(name) = std::thread::current().name() {
            obj.insert("thread".into(), name.into());
        }
        let suppressed = PANIC_SUPPRESSED.swap(0, Ordering::Relaxed);
        if suppressed > 0 {
            obj.insert("suppressed".into(), suppressed.into());
        }
        write_line(&obj);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_rfc3339_millis() {
        assert_eq!(format_time(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_796_206_530_123);
        assert_eq!(format_time(t), "2026-12-02T10:15:30.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(format_time(leap), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn time_level_msg_come_first() {
        let mut obj = Map::new();
        obj.insert("a".into(), 1.into());
        obj.insert("msg".into(), "m\"".into());
        obj.insert("level".into(), "info".into());
        obj.insert("time".into(), "t".into());
        obj.insert("z".into(), Value::Null);
        let line = String::from_utf8(line_bytes(&obj)).unwrap();
        assert_eq!(
            line,
            r#"{"time":"t","level":"info","msg":"m\"","a":1,"z":null}"#
        );
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            Value::Object(obj)
        );
    }
}
