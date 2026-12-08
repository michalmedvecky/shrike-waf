//! End-to-end tests of the nginx connector (spec 8, 11.1, 11.2).
//!
//! - [`peer`]: a test peer that speaks the daemon side of the connector
//!   protocol, with verdicts, delays and failures scripted per request.
//! - [`http`]: a minimal HTTP client and a stub upstream.
//! - [`nginx`]: runs nginx with the module in a private directory.
//!
//! The tests themselves are in `tests/nginx.rs`, built only with the
//! `nginx` feature; see README.md.

pub mod http;
pub mod nginx;
pub mod peer;

// The connector's helpers that need no nginx. The connector's own crate
// cannot run unit tests (its test binary would need nginx's symbols), so
// they are compiled and tested here, on every platform CI covers.
#[cfg(test)]
#[path = "../../../connectors/nginx/src/util.rs"]
#[allow(dead_code)]
mod connector_util;

/// Crockford base32 text of a ULID's 16 bytes (as the module prints it).
pub fn ulid_text(id: &[u8; 16]) -> String {
    const A: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let v = u128::from_be_bytes(*id);
    (0..26)
        .map(|i| {
            let idx = ((v >> (5 * (25 - i))) & 0x1f) as usize;
            char::from(A.get(idx).copied().unwrap_or(b'0'))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn ulid_text() {
        let id = 0x0156_3e3a_b5d3_d676_4c61_efb9_9302_bd5b_u128.to_be_bytes();
        assert_eq!(super::ulid_text(&id), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
    }

    #[test]
    fn ulid_text_matches_the_connector() {
        for seed in 0u8..=255 {
            let id: [u8; 16] =
                core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 7));
            let ours = super::ulid_text(&id);
            let connector = super::connector_util::ulid_text(&id);
            assert_eq!(ours.as_bytes(), connector.as_slice());
        }
    }
}
