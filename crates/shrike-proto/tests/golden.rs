//! Runs every golden frame in `testdata/proto/` (spec 5.6). The file format
//! is described in `testdata/proto/README.md`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde_json::Value;
use shrike_proto::{
    Action, DecodeError, Decoded, ErrorCode, ErrorFrame, Frame, Headers, Hello, HelloAck,
    HttpVersion, Payload, ReqBody, ReqHeaders, Verdict, decode, decode_frame,
};

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/proto")
        .join(sub)
}

fn cases(sub: &str) -> Vec<(String, Value)> {
    let mut out: Vec<_> = fs::read_dir(dir(sub))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            let stem = p.file_stem().unwrap().to_str().unwrap().to_owned();
            assert_eq!(v["name"], stem.as_str(), "name must match the file name");
            assert!(v["description"].is_string(), "{stem}: description");
            (stem, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!out.is_empty(), "no cases in {sub}");
    out
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The `hex` field: a hex string, or segments of hex strings and
/// `{"repeat": "<hex>", "count": n}`.
fn wire(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => unhex(s),
        Value::Array(segs) => segs.iter().flat_map(wire).collect(),
        Value::Object(o) => {
            let unit = unhex(o["repeat"].as_str().unwrap());
            unit.repeat(o["count"].as_u64().unwrap() as usize)
        }
        _ => panic!("bad hex value {v}"),
    }
}

fn leak(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}

/// A byte value in a meaning: a text string, `{"hex": ...}` or
/// `{"repeat": "<text>", "count": n}`.
fn bytes(v: &Value) -> &'static [u8] {
    leak(match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) if o.contains_key("hex") => unhex(o["hex"].as_str().unwrap()),
        Value::Object(o) => o["repeat"]
            .as_str()
            .unwrap()
            .as_bytes()
            .repeat(o["count"].as_u64().unwrap() as usize),
        _ => panic!("bad byte value {v}"),
    })
}

fn num<T: TryFrom<u64>>(v: &Value) -> T {
    T::try_from(v.as_u64().unwrap_or_else(|| panic!("not a number: {v}")))
        .unwrap_or_else(|_| panic!("out of range: {v}"))
}

fn flag(v: &Value) -> bool {
    v.as_bool().unwrap()
}

fn address(v: &Value) -> Option<SocketAddr> {
    v.as_str().map(|s| s.parse().unwrap())
}

fn array<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

/// Builds the frame a meaning describes.
fn meaning(m: &Value) -> Frame<'static> {
    let payload = match m["type"].as_str().unwrap() {
        "HELLO" => Payload::Hello(Hello {
            version: num(&m["version"]),
            connector_kind: bytes(&m["connector_kind"]),
            connector_version: bytes(&m["connector_version"]),
            server_version: bytes(&m["server_version"]),
            pid: num(&m["pid"]),
        }),
        "HELLO_ACK" => Payload::HelloAck(HelloAck {
            version: num(&m["version"]),
            daemon_version: bytes(&m["daemon_version"]),
            instance_id: bytes(&m["instance_id"]),
            max_streams: num(&m["max_streams"]),
        }),
        "REQ_HEADERS" => {
            let pairs: Vec<(&[u8], &[u8])> = m["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| (bytes(&h[0]), bytes(&h[1])))
                .collect();
            let pairs: &'static [(&[u8], &[u8])] = Box::leak(pairs.into_boxed_slice());
            let cl = m["content_length"].as_i64().unwrap();
            Payload::ReqHeaders(ReqHeaders {
                no_body: flag(&m["no_body"]),
                tls: flag(&m["tls"]),
                site: bytes(&m["site"]),
                peer: address(&m["peer"]),
                client: address(&m["client"]),
                server_port: num(&m["server_port"]),
                http_version: HttpVersion::from_u8(num(&m["http_version"])).unwrap(),
                method: bytes(&m["method"]),
                target: bytes(&m["target"]),
                content_length: (cl != -1).then(|| u64::try_from(cl).unwrap()),
                headers: Headers::from_pairs(pairs),
            })
        }
        "REQ_BODY" => Payload::ReqBody(ReqBody {
            last: flag(&m["last"]),
            truncated: flag(&m["truncated"]),
            data: bytes(&m["data"]),
        }),
        "VERDICT" => Payload::Verdict(Verdict {
            action: Action::from_u8(num(&m["action"])),
            status: num(&m["status"]),
            id: array(&unhex(m["id"].as_str().unwrap())),
            score: num(&m["score"]),
            reason: bytes(&m["reason"]),
            body_limit: num(&m["body_limit"]),
        }),
        "ABORT" => Payload::Abort,
        "PING" => Payload::Ping(array(bytes(&m["data"]))),
        "PONG" => Payload::Pong(array(bytes(&m["data"]))),
        "ERROR" => Payload::Error(ErrorFrame {
            code: ErrorCode(num(&m["code"])),
            message: bytes(&m["message"]),
        }),
        "EXTENSION" => Payload::Extension {
            ty: num(&m["ext_type"]),
            flags: num(&m["flags"]),
            payload: bytes(&m["payload"]),
        },
        t => panic!("unknown type {t}"),
    };
    Frame {
        stream_id: num(&m["stream_id"]),
        payload,
    }
}

/// Every prefix of a valid frame is incomplete and asks for a number of
/// bytes that does not overshoot the frame. Checks all prefixes of small
/// frames and a sample of large ones.
fn check_prefixes(name: &str, wire: &[u8]) {
    let n = wire.len();
    let cuts: Vec<usize> = if n <= 4096 {
        (0..n).collect()
    } else {
        (0..=20).chain([n / 2, n - 2, n - 1]).collect()
    };
    for cut in cuts {
        match decode(&wire[..cut]) {
            Ok(Decoded::Incomplete { needed }) => {
                assert!(needed > 0, "{name}: needed 0 at {cut}");
                let want = if cut < 16 { 16 - cut } else { n - cut };
                assert_eq!(needed, want, "{name}: needed at cut {cut}");
            }
            other => panic!("{name}: prefix of {cut} bytes gave {other:?}"),
        }
    }
}

#[test]
fn valid_frames_decode_to_their_meaning_and_encode_back() {
    for (name, case) in cases("valid") {
        let wire = wire(&case["hex"]);
        let expected = meaning(&case["frame"]);
        let (frame, len) =
            decode_frame(&wire).unwrap_or_else(|e| panic!("{name}: decode failed: {e:?}"));
        assert_eq!(len, wire.len(), "{name}: consumed length");
        assert_eq!(frame, expected, "{name}: decoded frame");

        // Streaming: the same frame, followed by the start of another.
        let mut more = wire.clone();
        more.extend_from_slice(&[0x01, 0x02]);
        assert_eq!(
            decode(&more),
            Ok(Decoded::Complete { frame, len }),
            "{name}: streaming decode"
        );
        check_prefixes(&name, &wire);

        let canonical = case.get("canonical").is_none_or(|c| c.as_bool().unwrap());
        let mut buf = vec![0u8; wire.len() + 8];
        let encoded = expected.encode(&mut buf);
        if let Some(refused) = case.get("encode") {
            // A frame that decodes but that an encoder must refuse.
            assert_eq!(refused, "refused", "{name}: encode");
            assert!(
                case.get("canonical").is_none(),
                "{name}: encode and canonical"
            );
            let want = case["encode_error"].as_str().unwrap();
            let err = encoded.expect_err(&name);
            assert_eq!(err.name(), want, "{name}: encode error");
            assert_eq!(expected.encoded_len(), Err(err), "{name}: encoded_len");
            continue;
        }
        let n = encoded.unwrap_or_else(|e| panic!("{name}: encode failed: {e:?}"));
        assert_eq!(expected.encoded_len(), Ok(n), "{name}: encoded_len");
        if canonical {
            assert_eq!(&buf[..n], &wire[..], "{name}: encoded bytes");
        } else {
            assert!(
                n < wire.len() || buf[..n] != wire[..],
                "{name}: marked non-canonical but encodes to the same bytes"
            );
            assert_eq!(decode_frame(&buf[..n]).unwrap().0, expected, "{name}");
        }
    }
}

/// Decodes the frames an invalid case lists, then expects its error, in
/// complete-buffer mode and in streaming mode.
#[test]
fn invalid_frames_fail_with_their_error() {
    for (name, case) in cases("invalid") {
        let wire = wire(&case["hex"]);
        let want = case["error"].as_str().unwrap();
        let frames: Vec<Frame<'static>> = case
            .get("frames")
            .map(|f| f.as_array().unwrap().iter().map(meaning).collect())
            .unwrap_or_default();

        let mut rest = &wire[..];
        for (i, expected) in frames.iter().enumerate() {
            let (frame, len) =
                decode_frame(rest).unwrap_or_else(|e| panic!("{name}: frame {i} failed: {e:?}"));
            assert_eq!(&frame, expected, "{name}: frame {i}");
            assert_eq!(decode(rest), Ok(Decoded::Complete { frame, len }), "{name}");
            rest = &rest[len..];
        }
        let err = decode_frame(rest).expect_err(&name);
        assert_eq!(err.name(), want, "{name}: error");
        match decode(rest) {
            Ok(Decoded::Incomplete { .. }) => {
                assert_eq!(err, DecodeError::Truncated, "{name}: streaming")
            }
            Err(e) => assert_eq!(e, err, "{name}: streaming error"),
            Ok(d) => panic!("{name}: streaming decode gave {d:?}"),
        }
    }
}

#[test]
fn every_frame_type_and_error_is_covered() {
    let valid = cases("valid");
    for ty in [
        "HELLO",
        "HELLO_ACK",
        "REQ_HEADERS",
        "REQ_BODY",
        "VERDICT",
        "ABORT",
        "PING",
        "PONG",
        "ERROR",
        "EXTENSION",
    ] {
        assert!(
            valid.iter().any(|(_, c)| c["frame"]["type"] == ty),
            "no valid case for {ty}"
        );
    }
    let invalid = cases("invalid");
    for e in [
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
    ] {
        assert!(
            invalid.iter().any(|(_, c)| c["error"] == e.name()),
            "no invalid case for {}",
            e.name()
        );
    }
}
