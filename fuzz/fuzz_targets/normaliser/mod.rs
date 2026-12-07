//! Invariants of the normaliser (contract C5) that hold for any input,
//! shared by the normaliser fuzz targets.

use std::sync::Arc;

use shrike_core::normaliser::{MAX_FIELDS, decode, normalise};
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
/// of the full view, and the two-step transaction view equal to the direct
/// one.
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
