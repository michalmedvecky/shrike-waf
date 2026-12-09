//! The standard process metrics (contract C8 "Process"), read from
//! `/proc` on Linux. Other platforms export none (C8: Linux only).

use crate::metrics::Encoder;

/// Writes the `process_*` families to `enc`. Values that cannot be read
/// are left out.
#[cfg(target_os = "linux")]
pub fn encode(enc: &mut Encoder) {
    use crate::metrics::Type;
    let p = read();
    let mut one = |name: &str, help: &str, kind: Type, v: Option<f64>| {
        if let Some(v) = v {
            enc.family(name, help, kind);
            enc.sample(name, &[], v);
        }
    };
    one(
        "process_cpu_seconds_total",
        "Total user and system CPU time spent in seconds.",
        Type::Counter,
        p.cpu_seconds,
    );
    one(
        "process_max_fds",
        "Maximum number of open file descriptors.",
        Type::Gauge,
        p.max_fds,
    );
    one(
        "process_open_fds",
        "Number of open file descriptors.",
        Type::Gauge,
        p.open_fds,
    );
    one(
        "process_resident_memory_bytes",
        "Resident memory size in bytes.",
        Type::Gauge,
        p.resident_bytes,
    );
    one(
        "process_start_time_seconds",
        "Start time of the process since unix epoch in seconds.",
        Type::Gauge,
        p.start_time,
    );
    one(
        "process_virtual_memory_bytes",
        "Virtual memory size in bytes.",
        Type::Gauge,
        p.virtual_bytes,
    );
}

/// Writes nothing: process metrics are Linux only (C8).
#[cfg(not(target_os = "linux"))]
pub fn encode(_: &mut Encoder) {}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Process {
    cpu_seconds: Option<f64>,
    max_fds: Option<f64>,
    open_fds: Option<f64>,
    resident_bytes: Option<f64>,
    start_time: Option<f64>,
    virtual_bytes: Option<f64>,
}

/// Clock ticks per second in `/proc/<pid>/stat`: `USER_HZ`, which the
/// kernel fixes at 100 for user space on every architecture Shrike
/// supports (x86-64, ARM64).
#[cfg(target_os = "linux")]
const TICKS: f64 = 100.0;

#[cfg(target_os = "linux")]
fn read() -> Process {
    let mut p = Process::default();
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        let fields = parse_stat(&stat);
        let field = |i: usize| fields.get(i).and_then(|f| f.parse::<f64>().ok());
        if let (Some(u), Some(s)) = (field(11), field(12)) {
            p.cpu_seconds = Some((u + s) / TICKS);
        }
        p.virtual_bytes = field(20);
        if let (Some(start), Some(boot)) = (field(19), boot_time()) {
            p.start_time = Some(boot + start / TICKS);
        }
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        p.resident_bytes = status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.trim().strip_suffix("kB"))
            .and_then(|v| v.trim().parse::<f64>().ok())
            .map(|kb| kb * 1024.0);
    }
    if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        p.open_fds = Some(dir.count() as f64);
    }
    if let Ok(limits) = std::fs::read_to_string("/proc/self/limits") {
        p.max_fds = limits
            .lines()
            .find_map(|l| l.strip_prefix("Max open files"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|soft| soft.parse::<f64>().ok());
    }
    p
}

/// The fields of `/proc/<pid>/stat` after the command name, which is in
/// parentheses and may itself contain spaces and parentheses: index 0 is
/// the state (field 3 in proc(5)).
#[cfg(any(target_os = "linux", test))]
fn parse_stat(stat: &str) -> Vec<&str> {
    match stat.rfind(')') {
        Some(i) => stat[i + 1..].split_whitespace().collect(),
        None => Vec::new(),
    }
}

#[cfg(target_os = "linux")]
fn boot_time() -> Option<f64> {
    std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_fields_after_the_command() {
        let stat = "4123 (shri ked) (x) S 1 4123 4123 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 9 0 12345 104857600 2560 rest";
        let f = parse_stat(stat);
        assert_eq!(f[0], "S");
        assert_eq!(f[11], "250"); // utime
        assert_eq!(f[12], "50"); // stime
        assert_eq!(f[19], "12345"); // starttime
        assert_eq!(f[20], "104857600"); // vsize
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_process() {
        let mut enc = Encoder::new();
        encode(&mut enc);
        let text = enc.finish();
        for name in [
            "process_cpu_seconds_total",
            "process_max_fds",
            "process_open_fds",
            "process_resident_memory_bytes",
            "process_start_time_seconds",
            "process_virtual_memory_bytes",
        ] {
            assert!(
                text.contains(&format!("\n{name} ")),
                "{name} missing:\n{text}"
            );
        }
    }
}
