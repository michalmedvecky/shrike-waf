//! Unit tests for what the golden frames do not reach: the encoder's
//! validation, the header API and the small helpers.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

extern crate std;

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::format;
use std::string::ToString;
use std::vec;
use std::vec::Vec;

use crate::*;

const ID: [u8; 16] = [7; 16];

fn verdict(action: Action, score: u8) -> Frame<'static> {
    Frame {
        stream_id: 1,
        payload: Payload::Verdict(Verdict {
            action,
            status: 403,
            id: ID,
            score,
            reason: b"r",
            body_limit: 0,
        }),
    }
}

fn req(headers: Headers<'static>) -> Frame<'static> {
    Frame {
        stream_id: 1,
        payload: Payload::ReqHeaders(ReqHeaders {
            no_body: true,
            tls: false,
            site: b"default",
            peer: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))),
            client: Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                2,
                0,
                0,
            ))),
            server_port: 80,
            http_version: HttpVersion::Http11,
            method: b"GET",
            target: b"/",
            content_length: None,
            headers,
        }),
    }
}

fn roundtrip(f: &Frame<'_>) -> Vec<u8> {
    let mut buf = vec![0; f.encoded_len().unwrap()];
    assert_eq!(f.encode(&mut buf), Ok(buf.len()));
    buf
}

#[test]
fn encode_reports_needed_size() {
    let f = verdict(Action::Block, 50);
    let len = f.encoded_len().unwrap();
    let mut small = vec![0; len - 1];
    assert_eq!(
        f.encode(&mut small),
        Err(EncodeError::BufferTooSmall { needed: len })
    );
    assert!(small.iter().all(|&b| b == 0), "nothing written on error");
    let mut big = vec![0; len + 10];
    assert_eq!(f.encode(&mut big), Ok(len));
}

#[test]
fn encode_rejects_what_decode_would_reject() {
    assert_eq!(
        verdict(Action::Block, 101).encoded_len(),
        Err(EncodeError::ScoreOutOfRange)
    );
    assert_eq!(
        verdict(Action::Unknown(1), 0).encoded_len(),
        Err(EncodeError::NonCanonicalAction)
    );
    assert!(verdict(Action::Unknown(4), 0).encoded_len().is_ok());

    let mut f = verdict(Action::Allow, 0);
    f.stream_id = 0;
    assert_eq!(f.encoded_len(), Err(EncodeError::InvalidStreamId));

    let hello = Frame {
        stream_id: 3,
        payload: Payload::HelloAck(HelloAck {
            version: 1,
            daemon_version: b"",
            instance_id: b"",
            max_streams: 1,
        }),
    };
    assert_eq!(hello.encoded_len(), Err(EncodeError::InvalidStreamId));

    let ext = Frame {
        stream_id: 0,
        payload: Payload::Extension {
            ty: 0x7F,
            flags: 0,
            payload: b"",
        },
    };
    assert_eq!(ext.encoded_len(), Err(EncodeError::InvalidExtensionType));

    let big = vec![0u8; MAX_BODY_LEN + 1];
    let body = Frame {
        stream_id: 1,
        payload: Payload::ReqBody(ReqBody {
            last: true,
            truncated: false,
            data: &big,
        }),
    };
    assert_eq!(body.encoded_len(), Err(EncodeError::BodyTooLarge));

    let long = vec![b'a'; usize::from(u16::MAX) + 1];
    let err = Frame {
        stream_id: 0,
        payload: Payload::Error(ErrorFrame {
            code: ErrorCode::INTERNAL,
            message: &long,
        }),
    };
    assert_eq!(err.encoded_len(), Err(EncodeError::StringTooLong));

    let huge = vec![0u8; MAX_PAYLOAD_LEN];
    let ext = Frame {
        stream_id: 0,
        payload: Payload::Extension {
            ty: 0x80,
            flags: 0,
            payload: &huge,
        },
    };
    assert_eq!(ext.encoded_len(), Ok(MAX_FRAME_LEN));
    let huge = vec![0u8; MAX_PAYLOAD_LEN + 1];
    let ext = Frame {
        stream_id: 0,
        payload: Payload::Extension {
            ty: 0x80,
            flags: 0,
            payload: &huge,
        },
    };
    assert_eq!(ext.encoded_len(), Err(EncodeError::PayloadTooLarge));
    let mut buf = vec![0; MAX_FRAME_LEN + 1];
    assert_eq!(ext.encode(&mut buf), Err(EncodeError::PayloadTooLarge));
}

#[test]
fn encode_checks_content_length_and_header_count() {
    let mut f = req(Headers::default());
    if let Payload::ReqHeaders(h) = &mut f.payload {
        h.content_length = Some(u64::MAX);
    }
    assert_eq!(f.encoded_len(), Err(EncodeError::BadContentLength));

    let pairs: Vec<(&[u8], &[u8])> = vec![(b"", b""); usize::from(u16::MAX) + 1];
    let pairs: &'static [(&[u8], &[u8])] = pairs.leak();
    assert_eq!(
        req(Headers::from_pairs(pairs)).encoded_len(),
        Err(EncodeError::TooManyHeaders)
    );
    let ok = &pairs[..usize::from(u16::MAX)];
    let f = req(Headers::from_pairs(ok));
    let wire = roundtrip(&f);
    assert_eq!(decode_frame(&wire).unwrap().0, f);
}

#[test]
fn ipv6_flow_info_and_scope_are_not_carried() {
    let mut f = req(Headers::default());
    if let Payload::ReqHeaders(h) = &mut f.payload {
        h.client = Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            2,
            9,
            9,
        )));
    }
    let wire = roundtrip(&f);
    let Payload::ReqHeaders(h) = decode_frame(&wire).unwrap().0.payload else {
        panic!()
    };
    let Some(SocketAddr::V6(c)) = h.client else {
        panic!()
    };
    assert_eq!((c.port(), c.flowinfo(), c.scope_id()), (2, 0, 0));
}

#[test]
fn headers_iterate_in_order_and_compare_by_content() {
    let pairs: &[(&[u8], &[u8])] = &[(b"a", b"1"), (b"b", b"22")];
    let f = req(Headers::from_pairs(pairs));
    let wire = roundtrip(&f);
    let Payload::ReqHeaders(h) = decode_frame(&wire).unwrap().0.payload else {
        panic!()
    };
    assert_eq!(h.headers.len(), 2);
    assert!(!h.headers.is_empty());
    let mut it = h.headers.iter();
    assert_eq!(it.len(), 2);
    assert_eq!(it.next(), Some((&b"a"[..], &b"1"[..])));
    assert_eq!(it.size_hint(), (1, Some(1)));
    assert_eq!(it.next(), Some((&b"b"[..], &b"22"[..])));
    assert_eq!(it.next(), None);
    assert_eq!(it.next(), None);
    assert_eq!(h.headers, Headers::from_pairs(pairs));
    assert_ne!(h.headers, Headers::from_pairs(&pairs[..1]));
    assert_ne!(
        h.headers,
        Headers::from_pairs(&[(b"a", b"1"), (b"b", b"23")])
    );
    assert_eq!((&h.headers).into_iter().count(), 2);
    assert_eq!(h.headers.into_iter().count(), 2);
    assert_eq!(format!("{:?}", Headers::default()), "[]");
    assert!(Headers::default().is_empty());
}

#[test]
fn wire_header_iterator_stops_on_inconsistent_bytes() {
    // Not reachable through the decoder, which validates first; the
    // iterator still ends instead of panicking.
    let h = Headers::from_wire(3, &[1, 0, b'a', 1, 0, 0, 0, b'b', 9]);
    let mut it = h.iter();
    assert_eq!(it.next(), Some((&b"a"[..], &b"b"[..])));
    assert_eq!(it.next(), None);
    assert_eq!(it.size_hint(), (0, Some(0)));
}

#[test]
fn decode_header_api() {
    let f = verdict(Action::Allow, 0);
    let wire = roundtrip(&f);
    let h = decode_header(&wire).unwrap();
    assert_eq!(h.ty, frame_type::VERDICT);
    assert_eq!(h.stream_id, 1);
    assert_eq!(h.flags, 0);
    assert_eq!(h.frame_len(), wire.len());
    assert_eq!(decode_header(&wire[..15]), Err(DecodeError::Truncated));
    let mut bad = wire.clone();
    bad[6] = 1;
    assert_eq!(decode_header(&bad), Err(DecodeError::ReservedNotZero));
}

#[test]
fn decode_reads_frames_back_to_back() {
    let mut wire = roundtrip(&verdict(Action::NeedBody, 1));
    let second = Frame {
        stream_id: 0,
        payload: Payload::Ping(*b"12345678"),
    };
    wire.extend_from_slice(&roundtrip(&second));
    let Ok(Decoded::Complete { len, .. }) = decode(&wire) else {
        panic!()
    };
    let Ok(Decoded::Complete { frame, len: len2 }) = decode(&wire[len..]) else {
        panic!()
    };
    assert_eq!(frame, second);
    assert_eq!(len + len2, wire.len());
}

#[test]
fn flags_are_encoded_and_unknown_bits_dropped() {
    let f = Frame {
        stream_id: 4,
        payload: Payload::ReqBody(ReqBody {
            last: false,
            truncated: true,
            data: b"x",
        }),
    };
    let mut wire = roundtrip(&f);
    assert_eq!(wire[5], flags::TRUNCATED);
    wire[5] = 0xF2;
    let (d, _) = decode_frame(&wire).unwrap();
    assert_eq!(d, f);
    assert_eq!(roundtrip(&d)[5], flags::TRUNCATED);

    let mut abort = roundtrip(&Frame {
        stream_id: 4,
        payload: Payload::Abort,
    });
    abort[5] = 0xFF;
    assert_eq!(decode_frame(&abort).unwrap().0.payload, Payload::Abort);
}

#[test]
fn value_conversions() {
    for v in 0..=u8::MAX {
        assert_eq!(Action::from_u8(v).to_u8(), v);
        if let Some(h) = HttpVersion::from_u8(v) {
            assert_eq!(h.to_u8(), v);
        }
    }
    assert_eq!(Action::from_u8(3), Action::Deceive);
    assert_eq!(Action::from_u8(4), Action::Unknown(4));
    assert_eq!(ErrorCode::OVERLOADED.name(), Some("OVERLOADED"));
    assert_eq!(ErrorCode(0).name(), None);
    for c in [
        ErrorCode::PROTOCOL_ERROR,
        ErrorCode::UNSUPPORTED_VERSION,
        ErrorCode::OVERLOADED,
        ErrorCode::INTERNAL,
        ErrorCode::SHUTTING_DOWN,
    ] {
        assert!(c.name().is_some());
    }
}

#[test]
fn errors_display_lowercase_without_period() {
    let decode = [
        DecodeError::Truncated,
        DecodeError::PayloadTooLarge,
        DecodeError::ReservedNotZero,
        DecodeError::ReservedType,
        DecodeError::UnknownType,
        DecodeError::InvalidStreamId,
        DecodeError::BadMagic,
        DecodeError::BadAddressFamily,
        DecodeError::ShortPayload,
        DecodeError::BodyTooLarge,
        DecodeError::ScoreOutOfRange,
        DecodeError::BadHttpVersion,
        DecodeError::BadContentLength,
    ];
    let encode = [
        EncodeError::BufferTooSmall { needed: 20 },
        EncodeError::PayloadTooLarge,
        EncodeError::StringTooLong,
        EncodeError::TooManyHeaders,
        EncodeError::BodyTooLarge,
        EncodeError::ScoreOutOfRange,
        EncodeError::BadContentLength,
        EncodeError::InvalidStreamId,
        EncodeError::InvalidExtensionType,
        EncodeError::NonCanonicalAction,
        EncodeError::BadBlockStatus,
    ];
    let msgs = decode
        .iter()
        .map(ToString::to_string)
        .chain(encode.iter().map(ToString::to_string));
    for m in msgs {
        assert!(!m.ends_with('.'), "{m}");
        let first = m.split(' ').next().unwrap();
        // Protocol names (HELLO, REQ_BODY, Action::Unknown) keep their case.
        assert!(
            first.chars().next().unwrap().is_lowercase()
                || first.contains(['_', ':'])
                || first.chars().all(|c| c.is_uppercase()),
            "{m}"
        );
    }
    let names: std::collections::BTreeSet<_> = decode.iter().map(|e| e.name()).collect();
    assert_eq!(names.len(), decode.len(), "names are unique");
    let names: std::collections::BTreeSet<_> = encode.iter().map(|e| e.name()).collect();
    assert_eq!(names.len(), encode.len(), "names are unique");
    assert_eq!(EncodeError::BadBlockStatus.name(), "bad_block_status");
}

#[test]
fn unfinished_req_headers_never_decode() {
    let Payload::ReqHeaders(fixed) = req(Headers::default()).payload else {
        panic!()
    };
    let mut buf = vec![0u8; 512];
    let mut enc = ReqHeadersEncoder::new(&mut buf, 1, &fixed).unwrap();
    // Header bytes a client could choose, shaped like a frame.
    enc.push(b"x", &[0u8; 32]).unwrap();
    let n = enc.written();
    let len = enc.finish();
    assert_eq!(n, len);
    assert!(decode_frame(&buf[..len]).is_ok());

    // The encoder dropped without finish().
    let mut buf = vec![0u8; 512];
    let n = {
        let mut enc = ReqHeadersEncoder::new(&mut buf, 1, &fixed).unwrap();
        enc.push(b"x", &[0u8; 32]).unwrap();
        enc.written()
    };
    assert_eq!(buf[..4], u32::MAX.to_le_bytes());
    assert_eq!(decode(&buf[..n]), Err(DecodeError::PayloadTooLarge));
    assert_eq!(decode_frame(&buf[..n]), Err(DecodeError::PayloadTooLarge));
}

#[test]
fn block_status_is_checked_on_encode_only() {
    for (action, status, ok) in [
        (Action::Block, 403, true),
        (Action::Block, 400, true),
        (Action::Block, 599, true),
        (Action::Block, 444, false),
        (Action::Block, 399, false),
        (Action::Block, 600, false),
        (Action::Block, 0, false),
        (Action::Deceive, 200, false),
        (Action::Deceive, 403, true),
        (Action::Allow, 0, true),
        (Action::NeedBody, 0, true),
        (Action::Unknown(9), 0, true),
    ] {
        let mut f = verdict(action, 1);
        if let Payload::Verdict(v) = &mut f.payload {
            v.status = status;
        }
        let r = f.encoded_len();
        assert_eq!(r.is_ok(), ok, "{action:?} {status}");
        if !ok {
            assert_eq!(r, Err(EncodeError::BadBlockStatus));
        }
    }
    // The decoder accepts any status; block_status() applies the fallback.
    let mut wire = roundtrip(&verdict(Action::Block, 1));
    wire[17..19].copy_from_slice(&444u16.to_le_bytes());
    let Payload::Verdict(v) = decode_frame(&wire).unwrap().0.payload else {
        panic!()
    };
    assert_eq!((v.status, v.block_status()), (444, 403));
    let ok = verdict(Action::Block, 1);
    let Payload::Verdict(v) = ok.payload else {
        panic!()
    };
    assert_eq!(v.block_status(), 403);
    assert!(!Verdict::is_block_status(444));
}

#[test]
fn frame_header_encodes_raw_and_validated() {
    let raw = FrameHeader {
        payload_len: u32::MAX,
        ty: 0x30,
        flags: 0xAB,
        stream_id: 0x0102_0304_0506_0708,
    };
    let bytes = raw.encode();
    assert_eq!(bytes[..4], [0xFF; 4]);
    assert_eq!(bytes[4..8], [0x30, 0xAB, 0, 0]);
    assert_eq!(bytes[8..], 0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(decode_header(&bytes), Err(DecodeError::PayloadTooLarge));

    let body = Frame {
        stream_id: 3,
        payload: Payload::ReqBody(ReqBody {
            last: true,
            truncated: false,
            data: b"hello",
        }),
    };
    let h = body.header().unwrap();
    assert_eq!(
        h,
        FrameHeader {
            payload_len: 5,
            ty: frame_type::REQ_BODY,
            flags: flags::LAST,
            stream_id: 3
        }
    );
    // Vectored send: header bytes, then the body slice.
    let mut vectored = h.encode().to_vec();
    vectored.extend_from_slice(b"hello");
    assert_eq!(vectored, roundtrip(&body));
    assert_eq!(decode_header(&vectored), Ok(h));
    assert_eq!(
        verdict(Action::Block, 101).header(),
        Err(EncodeError::ScoreOutOfRange)
    );
}

#[test]
fn req_headers_encoder_matches_from_pairs() {
    let pairs: &[(&[u8], &[u8])] = &[(b"host", b"example.com"), (b"", b""), (b"x", b"yz")];
    let whole = roundtrip(&req(Headers::from_pairs(pairs)));

    let base = req(Headers::default());
    let Payload::ReqHeaders(fixed) = base.payload else {
        panic!()
    };
    let mut buf = vec![0u8; 512];
    let mut enc = ReqHeadersEncoder::new(&mut buf, 1, &fixed).unwrap();
    for (n, v) in pairs {
        enc.push(n, v).unwrap();
    }
    assert_eq!(enc.header_count(), 3);
    assert_eq!(enc.written(), whole.len());
    let len = enc.finish();
    assert_eq!(&buf[..len], &whole[..]);

    // Headers already in the struct are written first.
    let mut first = fixed;
    first.headers = Headers::from_pairs(&pairs[..1]);
    let mut buf2 = vec![0u8; 512];
    let mut enc = ReqHeadersEncoder::new(&mut buf2, 1, &first).unwrap();
    for (n, v) in &pairs[1..] {
        enc.push(n, v).unwrap();
    }
    let len = enc.finish();
    assert_eq!(&buf2[..len], &whole[..]);

    // No headers at all.
    let mut buf3 = vec![0u8; 512];
    let len = ReqHeadersEncoder::new(&mut buf3, 1, &fixed)
        .unwrap()
        .finish();
    assert_eq!(&buf3[..len], &roundtrip(&base)[..]);
}

#[test]
fn req_headers_encoder_errors_leave_it_usable() {
    let Payload::ReqHeaders(fixed) = req(Headers::default()).payload else {
        panic!()
    };
    let base_len = req(Headers::default()).encoded_len().unwrap();

    let mut tiny = vec![0u8; base_len - 1];
    assert_eq!(
        ReqHeadersEncoder::new(&mut tiny, 1, &fixed).unwrap_err(),
        EncodeError::BufferTooSmall { needed: base_len }
    );
    let mut zero = vec![0u8; 64];
    assert_eq!(
        ReqHeadersEncoder::new(&mut zero, 0, &fixed).unwrap_err(),
        EncodeError::InvalidStreamId
    );

    let mut buf = vec![0u8; base_len + 10];
    let mut enc = ReqHeadersEncoder::new(&mut buf, 1, &fixed).unwrap();
    enc.push(b"a", b"b").unwrap(); // 8 bytes
    assert_eq!(
        enc.push(b"a", b"b"),
        Err(EncodeError::BufferTooSmall {
            needed: base_len + 16
        })
    );
    let long = vec![0u8; 70_000];
    assert_eq!(enc.push(&long, b""), Err(EncodeError::StringTooLong));
    assert_eq!(enc.header_count(), 1);
    let len = enc.finish();
    let Payload::ReqHeaders(h) = decode_frame(&buf[..len]).unwrap().0.payload else {
        panic!()
    };
    assert_eq!(h.headers, Headers::from_pairs(&[(b"a", b"b")]));

    // Past 1 MiB of payload.
    let mut big = vec![0u8; MAX_FRAME_LEN + 100];
    let mut enc = ReqHeadersEncoder::new(&mut big, 1, &fixed).unwrap();
    let room = MAX_FRAME_LEN - enc.written() - 6;
    let value = vec![b'v'; room];
    assert_eq!(enc.push(b"", &value[..room]), Ok(()));
    assert_eq!(enc.push(b"", b""), Err(EncodeError::PayloadTooLarge));
    let len = enc.finish();
    assert_eq!(len, MAX_FRAME_LEN);
    assert!(decode_frame(&big[..len]).is_ok());

    // 65535 headers, then no more.
    let mut many = vec![0u8; base_len + 6 * 65_536];
    let mut enc = ReqHeadersEncoder::new(&mut many, 1, &fixed).unwrap();
    for _ in 0..u16::MAX {
        enc.push(b"", b"").unwrap();
    }
    assert_eq!(enc.push(b"", b""), Err(EncodeError::TooManyHeaders));
    let len = enc.finish();
    let Payload::ReqHeaders(h) = decode_frame(&many[..len]).unwrap().0.payload else {
        panic!()
    };
    assert_eq!(h.headers.len(), usize::from(u16::MAX));
}
