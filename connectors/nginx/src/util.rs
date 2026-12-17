//! Helpers without nginx types, unit tested on their own.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Crockford base32 alphabet used by ULIDs.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Length of a ULID in text form.
pub const ULID_TEXT_LEN: usize = 26;

/// The canonical text form of a ULID given as its 16 bytes, most
/// significant byte first (C2 rule 5).
pub fn ulid_text(id: &[u8; 16]) -> [u8; ULID_TEXT_LEN] {
    let v = u128::from_be_bytes(*id);
    let mut out = [0u8; ULID_TEXT_LEN];
    // 26 characters of 5 bits cover 130 bits; the first one carries the top
    // 3 bits of the 128.
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 5 * (ULID_TEXT_LEN - 1 - i);
        let idx = ((v >> shift) & 0x1f) as usize;
        *slot = CROCKFORD[idx];
    }
    out
}

/// Whether `name` is a valid site name: an RFC 1123 label
/// (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, conventions page).
pub fn valid_site(name: &[u8]) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match name {
        [] => false,
        [only] => alnum(*only),
        [first, middle @ .., last] => {
            name.len() <= 63
                && alnum(*first)
                && alnum(*last)
                && middle.iter().all(|&b| alnum(b) || b == b'-')
        }
    }
}

/// First reconnect delay after a connection to the daemon is lost (spec 8.4).
pub const BACKOFF_MIN_MS: usize = 100;
/// Longest reconnect delay (spec 8.4): inspection resumes at most about this
/// long after the daemon is back, however long it was away.
pub const BACKOFF_MAX_MS: usize = 1000;

/// The delay after `current`: doubled, capped at [`BACKOFF_MAX_MS`].
pub fn next_backoff(current: usize) -> usize {
    current
        .saturating_mul(2)
        .clamp(BACKOFF_MIN_MS, BACKOFF_MAX_MS)
}

/// A Unix time in seconds, displayed as an RFC 3339 UTC time
/// (`2026-12-17T09:30:00Z`), for log lines.
pub struct Rfc3339(pub i64);

impl core::fmt::Display for Rfc3339 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let days = self.0.div_euclid(86_400);
        let secs = self.0.rem_euclid(86_400);
        // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs / 60 % 60,
            secs % 60
        )
    }
}

/// An IPv4 socket address from the raw fields of `sockaddr_in`: the address
/// bytes in network order and the port in network order.
pub fn v4(addr_be: [u8; 4], port_be: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(addr_be)), u16::from_be(port_be))
}

/// An IPv6 socket address from the raw fields of `sockaddr_in6`.
pub fn v6(addr_be: [u8; 16], port_be: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(addr_be)), u16::from_be(port_be))
}

/// Writes the decimal form of `v` into `buf` and returns the bytes used.
pub fn decimal(v: u8, buf: &mut [u8; 3]) -> &[u8] {
    let digits = [v / 100, (v / 10) % 10, v % 10];
    let skip = if v >= 100 {
        0
    } else if v >= 10 {
        1
    } else {
        2
    };
    for (dst, d) in buf.iter_mut().zip(digits) {
        *dst = b'0' + d;
    }
    &buf[skip..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulid_text_known_values() {
        assert_eq!(&ulid_text(&[0; 16]), b"00000000000000000000000000");
        assert_eq!(&ulid_text(&[0xff; 16]), b"7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
        // Example from the ULID specification: 01ARZ3NDEKTSV4RRFFQ69G5FAV.
        let id = 0x0156_3e3a_b5d3_d676_4c61_efb9_9302_bd5b_u128.to_be_bytes();
        assert_eq!(&ulid_text(&id), b"01ARZ3NDEKTSV4RRFFQ69G5FAV");
    }

    #[test]
    fn site_names() {
        for ok in [&b"default"[..], b"a", b"0", b"shop-eu-1", &[b'a'; 63]] {
            assert!(valid_site(ok), "{:?}", ok);
        }
        for bad in [&b""[..], b"-a", b"a-", b"Shop", b"a_b", b"a.b", &[b'a'; 64]] {
            assert!(!valid_site(bad), "{:?}", bad);
        }
    }

    #[test]
    fn backoff_doubles_to_the_cap() {
        let mut d = 0;
        let mut seen = vec![];
        for _ in 0..8 {
            d = next_backoff(d);
            seen.push(d);
        }
        assert_eq!(seen, [100, 200, 400, 800, 1000, 1000, 1000, 1000]);
    }

    #[test]
    fn rfc3339_times() {
        let t = |s| Rfc3339(s).to_string();
        assert_eq!(t(0), "1970-01-01T00:00:00Z");
        assert_eq!(t(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(t(1_798_018_199), "2026-12-23T09:29:59Z");
        assert_eq!(t(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(t(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn addresses() {
        assert_eq!(
            v4([192, 0, 2, 10], 51334u16.to_be()).to_string(),
            "192.0.2.10:51334"
        );
        let mut a = [0u8; 16];
        a[15] = 1;
        assert_eq!(v6(a, 443u16.to_be()).to_string(), "[::1]:443");
    }

    #[test]
    fn decimals() {
        let mut b = [0; 3];
        assert_eq!(decimal(0, &mut b), b"0");
        assert_eq!(decimal(7, &mut b), b"7");
        assert_eq!(decimal(42, &mut b), b"42");
        assert_eq!(decimal(100, &mut b), b"100");
        assert_eq!(decimal(255, &mut b), b"255");
    }
}
