//! Times as the API writes them: RFC 3339 in UTC with milliseconds
//! (`dev-docs/conventions.md`), and the API's time filters (an RFC 3339
//! time, or a duration back from now such as `24h`).
//!
//! Small enough to keep here instead of a date crate.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch, now. 0 if the clock is before 1970.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day number from 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `2026-12-09T10:00:00.000Z` for milliseconds since the epoch.
pub fn format_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

fn digits(s: &[u8], n: usize) -> Option<i64> {
    if s.len() < n || !s[..n].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s[..n].iter().fold(0, |a, &c| a * 10 + i64::from(c - b'0')))
}

/// Parses an RFC 3339 time (`2026-12-09T10:00:00Z`, fractions and offsets
/// allowed) to milliseconds since the epoch; fractions below a millisecond
/// are cut.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d) = (digits(b, 4)?, digits(&b[5..], 2)?, digits(&b[8..], 2)?);
    let (h, mi, se) = (
        digits(&b[11..], 2)?,
        digits(&b[14..], 2)?,
        digits(&b[17..], 2)?,
    );
    let month_days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max_day = if mo == 2 && leap {
        29
    } else {
        *month_days.get(usize::try_from(mo - 1).ok()?)?
    };
    if !(1..=12).contains(&mo) || !(1..=max_day).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut i = 19;
    let mut frac_ms = 0;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let n = i - start;
        if !(1..=9).contains(&n) {
            return None;
        }
        let mut ms = 0;
        for k in 0..3 {
            ms = ms * 10
                + b.get(start + k)
                    .filter(|_| k < n)
                    .map_or(0, |c| i64::from(c - b'0'));
        }
        frac_ms = ms;
    }
    let offset_min = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
            let off = digits(&b[i + 1..], 2)? * 60 + digits(&b[i + 4..], 2)?;
            if *sign == b'+' { off } else { -off }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + se.min(59) - offset_min * 60;
    Some(secs * 1000 + frac_ms)
}

/// Parses an API time filter (C3 `TimeFilter`): an RFC 3339 time, or a
/// positive duration back from `now_ms` with unit `s`, `m`, `h` or `d`.
pub fn parse_filter(s: &str, now_ms: i64) -> Option<i64> {
    if let Some(unit) = s.bytes().last()
        && matches!(unit, b's' | b'm' | b'h' | b'd')
        && s.len() >= 2
        && s.len() <= 10
        && s.as_bytes()[0] != b'0'
        && s[..s.len() - 1].bytes().all(|c| c.is_ascii_digit())
    {
        let n: i64 = s[..s.len() - 1].parse().ok()?;
        let unit_ms = match unit {
            b's' => 1000,
            b'm' => 60_000,
            b'h' => 3_600_000,
            _ => 86_400_000,
        };
        return Some(now_ms - n * unit_ms);
    }
    parse_rfc3339(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses() {
        assert_eq!(format_ms(0), "1970-01-01T00:00:00.000Z");
        let t = parse_rfc3339("2026-12-09T10:00:00.123Z").unwrap();
        assert_eq!(format_ms(t), "2026-12-09T10:00:00.123Z");
        assert_eq!(parse_rfc3339("2026-12-09T11:00:00.123456+01:00"), Some(t));
        assert_eq!(
            parse_rfc3339("2024-02-29T00:00:00Z")
                .map(format_ms)
                .unwrap(),
            "2024-02-29T00:00:00.000Z"
        );
        for bad in [
            "2026-12-09",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-09T10:00:00",
            "2026-12-09T10:00:00.Z",
            "2026-12-09T24:00:00Z",
            "2026-12-09T10:00:00+0100",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
        for ms in [1, 86_399_999, 1_765_274_400_000, 253_402_300_799_999] {
            assert_eq!(parse_rfc3339(&format_ms(ms)), Some(ms));
        }
    }

    #[test]
    fn filters() {
        let now = 1_000_000_000;
        assert_eq!(parse_filter("15m", now), Some(now - 900_000));
        assert_eq!(parse_filter("1d", now), Some(now - 86_400_000));
        assert_eq!(parse_filter("0h", now), None);
        assert_eq!(parse_filter("h", now), None);
        assert_eq!(parse_filter("1w", now), None);
        assert!(parse_filter("2026-12-09T10:00:00Z", now).is_some());
    }
}
