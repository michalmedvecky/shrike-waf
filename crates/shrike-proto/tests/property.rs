//! Property tests with a seeded generator (no dependencies, reproducible):
//!
//! 1. Any valid frame encodes, and decodes back to an equal frame.
//! 2. Any byte sequence decodes without panicking; whatever decodes
//!    re-encodes to bytes that decode to the same frame; the streaming
//!    decoder agrees with itself on every prefix.
//!
//! The fuzz targets in `fuzz/` check property 2 much harder; this test keeps
//! a cheap version of it in every `cargo test`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use shrike_proto::{
    Action, Address, Decoded, EncodeError, ErrorCode, ErrorFrame, Frame, Headers, Hello, HelloAck,
    HttpVersion, Payload, ReqBody, ReqHeaders, Verdict, decode,
};

/// xorshift64*: small, fast, good enough to spread test inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bool(&mut self) -> bool {
        self.next() & 1 == 1
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        // Mostly short strings, sometimes long ones.
        let len = if self.below(16) == 0 {
            self.below(max as u64 + 1)
        } else {
            self.below(24)
        } as usize;
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn leaked(&mut self, max: usize) -> &'static [u8] {
        self.bytes(max).leak()
    }
    fn address(&mut self) -> Address {
        match self.below(3) {
            0 => None,
            1 => Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(self.next() as u32),
                self.next() as u16,
            ))),
            _ => Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(u128::from(self.next()) << 64 | u128::from(self.next())),
                self.next() as u16,
                0,
                0,
            ))),
        }
    }
    fn stream(&mut self, zero: bool) -> u64 {
        if zero {
            0
        } else {
            1 + self.below(u64::MAX - 1)
        }
    }

    fn frame(&mut self) -> Frame<'static> {
        let payload = match self.below(10) {
            0 => Payload::Hello(Hello {
                version: self.next() as u16,
                connector_kind: self.leaked(300),
                connector_version: self.leaked(300),
                server_version: self.leaked(300),
                pid: self.next() as u32,
            }),
            1 => Payload::HelloAck(HelloAck {
                version: self.next() as u16,
                daemon_version: self.leaked(300),
                instance_id: self.leaked(300),
                max_streams: self.next() as u32,
            }),
            2 => {
                let n = self.below(20) as usize;
                let pairs: Vec<(&[u8], &[u8])> = (0..n)
                    .map(|_| (self.leaked(100), self.leaked(1000)))
                    .collect();
                Payload::ReqHeaders(ReqHeaders {
                    no_body: self.bool(),
                    tls: self.bool(),
                    site: self.leaked(100),
                    peer: self.address(),
                    client: self.address(),
                    server_port: self.next() as u16,
                    http_version: [
                        HttpVersion::Http10,
                        HttpVersion::Http11,
                        HttpVersion::Http2,
                        HttpVersion::Http3,
                    ][self.below(4) as usize],
                    method: self.leaked(20),
                    target: self.leaked(5000),
                    content_length: self.bool().then(|| self.next() >> 1),
                    headers: Headers::from_pairs(pairs.leak()),
                })
            }
            3 => Payload::ReqBody(ReqBody {
                last: self.bool(),
                truncated: self.bool(),
                data: self.leaked(65536),
            }),
            4 => Payload::Verdict(Verdict {
                action: match self.below(5) {
                    0 => Action::Allow,
                    1 => Action::Block,
                    2 => Action::NeedBody,
                    3 => Action::Deceive,
                    _ => Action::from_u8(self.next() as u8),
                },
                // Any status: the encoder must refuse exactly the BLOCK and
                // DECEIVE verdicts whose status is not a block status.
                status: self.next() as u16,
                id: (u128::from(self.next()) << 64 | u128::from(self.next())).to_be_bytes(),
                score: self.below(101) as u8,
                reason: self.leaked(300),
                body_limit: self.next() as u32,
            }),
            5 => Payload::Abort,
            6 => Payload::Ping(self.next().to_le_bytes()),
            7 => Payload::Pong(self.next().to_le_bytes()),
            8 => Payload::Error(ErrorFrame {
                code: ErrorCode(self.next() as u16),
                message: self.leaked(300),
            }),
            _ => Payload::Extension {
                ty: 0x80 | self.next() as u8,
                flags: self.next() as u8,
                payload: self.leaked(3000),
            },
        };
        let stream_id = match payload {
            Payload::Hello(_) | Payload::HelloAck(_) => 0,
            Payload::ReqHeaders(_) | Payload::ReqBody(_) | Payload::Verdict(_) | Payload::Abort => {
                self.stream(false)
            }
            _ => {
                let zero = self.bool();
                self.stream(zero)
            }
        };
        Frame { stream_id, payload }
    }
}

/// The refusal rule: the encoder refuses a frame it could otherwise encode
/// exactly when it is a BLOCK or DECEIVE verdict without a block status.
fn refused(f: &Frame<'_>) -> bool {
    matches!(
        f.payload,
        Payload::Verdict(v)
            if matches!(v.action, Action::Block | Action::Deceive)
                && !Verdict::is_block_status(v.status)
    )
}

fn encode(f: &Frame<'_>) -> Vec<u8> {
    let mut buf = vec![0; f.encoded_len().expect("valid frame")];
    let n = f.encode(&mut buf).expect("encode");
    assert_eq!(n, buf.len());
    buf
}

/// Checks the decoder's promises for one input; returns whether a frame
/// decoded.
fn check_input(input: &[u8]) -> bool {
    let full = decode(input);
    if let Ok(Decoded::Complete { frame, len }) = full {
        assert!(len <= input.len());
        // The one frame that decodes but does not re-encode: a BLOCK or
        // DECEIVE with a status a daemon must not send (C2 rule 17).
        if refused(&frame) {
            assert_eq!(frame.encoded_len(), Err(EncodeError::BadBlockStatus));
            let Payload::Verdict(v) = frame.payload else {
                unreachable!()
            };
            assert_eq!(v.block_status(), Verdict::FALLBACK_BLOCK_STATUS);
            return true;
        }
        // Re-encoding gives a frame that decodes equal, and is never longer
        // (trailing bytes and unknown flag bits are dropped).
        let again = encode(&frame);
        assert!(again.len() <= len);
        assert_eq!(
            decode(&again),
            Ok(Decoded::Complete {
                frame,
                len: again.len()
            })
        );
        // Every prefix shorter than the frame is incomplete, with an exact
        // count of missing bytes.
        for cut in [0, 1, 15, 16, 17, len / 2, len.saturating_sub(1)] {
            if cut < len {
                let want = if cut < 16 { 16 - cut } else { len - cut };
                assert_eq!(
                    decode(&input[..cut]),
                    Ok(Decoded::Incomplete { needed: want })
                );
            }
        }
        return true;
    }
    if let Err(e) = full {
        // A header error shows up as soon as the header is complete.
        if input.len() > 16 && shrike_proto::decode_header(input).is_err() {
            assert_eq!(decode(&input[..16]), Err(e));
        }
    }
    false
}

#[test]
fn valid_frames_roundtrip() {
    let mut rng = Rng(0x5EED_5481);
    let mut refusals = 0;
    for _ in 0..20_000 {
        let f = rng.frame();
        if refused(&f) {
            assert_eq!(f.encoded_len(), Err(EncodeError::BadBlockStatus));
            let mut buf = vec![0; 1 << 17];
            assert_eq!(f.encode(&mut buf), Err(EncodeError::BadBlockStatus));
            refusals += 1;
            continue;
        }
        let wire = encode(&f);
        assert_eq!(
            decode(&wire),
            Ok(Decoded::Complete {
                frame: f,
                len: wire.len()
            })
        );
        assert!(check_input(&wire));
    }
    // Most random statuses are not block statuses, so BLOCK and DECEIVE
    // are refused often, and other actions are not refused at all.
    assert!(refusals > 100, "only {refusals} refusals");
}

#[test]
fn mutated_frames_never_panic() {
    let mut rng = Rng(0xBAD_F00D);
    let mut decoded = 0;
    for _ in 0..50_000 {
        let f = rng.frame();
        if refused(&f) {
            continue;
        }
        let mut wire = encode(&f);
        for _ in 0..1 + rng.below(4) {
            let i = rng.below(wire.len() as u64) as usize;
            match rng.below(4) {
                0 => wire[i] = rng.next() as u8,
                1 => wire[i] ^= 1 << rng.below(8),
                2 => wire.truncate(i),
                _ => wire.insert(i, rng.next() as u8),
            }
            if wire.is_empty() {
                break;
            }
        }
        if check_input(&wire) {
            decoded += 1;
        }
    }
    // Sanity: the mutations should leave some frames decodable.
    assert!(decoded > 1000, "only {decoded} mutated frames decoded");
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(42);
    for _ in 0..50_000 {
        let len = rng.below(64) as usize;
        let mut input: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Give some inputs a plausible header so that payload parsing runs.
        if input.len() >= 16 && rng.bool() {
            let payload = (input.len() - 16) as u32;
            input[..4].copy_from_slice(&payload.to_le_bytes());
            input[6] = 0;
            input[7] = 0;
        }
        check_input(&input);
    }
}
