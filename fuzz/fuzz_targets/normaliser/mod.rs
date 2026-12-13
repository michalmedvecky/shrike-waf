//! Invariants of the normaliser (contract C5) that hold for any input,
//! shared by the normaliser fuzz targets.

use std::sync::Arc;

use shrike_core::normaliser::{MAX_FIELDS, decode, normalise};
use shrike_core::prefilter::{Prefilter, prefilter_clears};
use shrike_core::{
    BodyState, Bytes, Client, FieldRef, Header, HttpVersion, LocationKind, Request, Transaction,
    TransactionId,
};

/// A request with `target` and `headers`.
pub fn request(target: &[u8], headers: Vec<(Vec<u8>, Vec<u8>)>) -> Request {
    let mut r = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::copy_from_slice(target),
        HttpVersion::Http11,
    );
    r.headers = headers
        .into_iter()
        .map(|(name, value)| Header {
            name: name.into(),
            value: value.into(),
        })
        .collect();
    r
}

/// Normalises `request` with `body`, complete and truncated, and checks every
/// invariant: field limit, path first, `decode(kind, raw) == decoded`,
/// decoded no longer than raw, name length, the headers view being a prefix
/// of the full view, the two-step transaction view equal to the direct
/// one, and the prefilter invariants of every field ([`prefilter`]).
pub fn check(request: Request, body: &[u8]) {
    let body = Bytes::copy_from_slice(body);
    let headers = normalise(&request, &body, BodyState::None);
    assert!(headers.fields().len() < MAX_FIELDS);
    for state in [BodyState::Complete, BodyState::Truncated] {
        let full = normalise(&request, &body, state);
        assert!(full.fields().len() <= MAX_FIELDS);
        assert_eq!(full.fields()[0].kind, LocationKind::Path);
        for f in full.fields() {
            assert_eq!(decode(f.kind, &f.raw), f.decoded.to_vec());
            assert!(f.decoded.len() <= f.raw.len());
            assert!(f.name.len() <= FieldRef::MAX_NAME_BYTES);
            prefilter(f.kind, &f.decoded);
        }
        assert_eq!(&full.fields()[..headers.fields().len()], headers.fields());
        assert!(full.partial_parse() || !headers.partial_parse());

        let mut tx = Transaction::new(
            TransactionId::from_bytes([0; 16]),
            Arc::from("fuzz"),
            Client {
                peer: None,
                address: None,
            },
            request.clone(),
        );
        assert_eq!(tx.parsed(), &headers);
        tx.set_body(body.clone(), state);
        assert_eq!(tx.parsed(), &full);
    }
}

/// The prefilter versions on one field (contract C6, "Prefilter version"):
/// version 1 is the value rule whatever the kind; version 2 clears at least
/// what version 1 clears, differs from it only on the path, and clears a
/// path exactly when [`plain_path`], an independent reading of the rule,
/// says so. A path version 2 clears never holds what issue #114 requires to
/// stay scored.
pub fn prefilter(kind: LocationKind, decoded: &[u8]) {
    let v1 = Prefilter::V1.clears(kind, decoded);
    let v2 = Prefilter::V2.clears(kind, decoded);
    assert_eq!(v1, prefilter_clears(decoded));
    assert!(!v1 || v2);
    if kind != LocationKind::Path {
        assert_eq!(v1, v2);
        return;
    }
    assert_eq!(v2, v1 || plain_path(decoded), "{decoded:?}");
    if v2 && !v1 {
        assert!(decoded.len() <= 256 && decoded.starts_with(b"/"));
        assert!(
            !decoded
                .windows(2)
                .any(|w| w == b".." || w == b"//" || w == b"/.")
        );
        assert!(
            !decoded
                .iter()
                .any(|b| b"%\\:;|&$`'\"<>{}()[] \t\r\n\0+=~#?!*".contains(b))
        );
        assert!(decoded.iter().all(u8::is_ascii));
    }
}

/// The version 2 path rule, written differently from `shrike-core`'s: split
/// into segments, then test each.
fn plain_path(v: &[u8]) -> bool {
    if v.len() > 256 || v.first() != Some(&b'/') {
        return false;
    }
    let segments: Vec<&[u8]> = v[1..].split(|&b| b == b'/').collect();
    segments.iter().enumerate().all(|(i, s)| {
        if s.is_empty() {
            return i + 1 == segments.len();
        }
        s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"_-.,@".contains(&b))
            && !s.starts_with(b".")
            && !s.ends_with(b".")
            && !s.windows(2).any(|w| w == b"..")
    })
}
