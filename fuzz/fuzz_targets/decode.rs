//! Arbitrary bytes into the decoder. It must never panic, and a reader that
//! receives the same bytes in chunks must see exactly the frames, and the
//! error, that decoding the whole buffer gives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shrike_proto::{DecodeError, Decoded, Frame, HEADER_LEN, MAX_FRAME_LEN, decode, decode_frame};

fuzz_target!(|data: &[u8]| {
    // Whole buffer: every frame back to back, then how it ends.
    let mut frames: Vec<Frame<'_>> = Vec::new();
    let mut rest = data;
    let end = loop {
        match decode(rest) {
            Ok(Decoded::Complete { frame, len }) => {
                assert!((HEADER_LEN..=rest.len()).contains(&len));
                assert_eq!(decode_frame(rest), Ok((frame, len)));
                frames.push(frame);
                rest = &rest[len..];
            }
            Ok(Decoded::Incomplete { needed }) => {
                assert!(needed > 0);
                assert!(rest.len() + needed <= MAX_FRAME_LEN);
                assert_eq!(decode_frame(rest), Err(DecodeError::Truncated));
                break None;
            }
            Err(e) => {
                assert_ne!(e, DecodeError::Truncated);
                assert_eq!(decode_frame(rest), Err(e));
                break Some(e);
            }
        }
    };

    // Streaming: the same bytes in chunks of 1 to 64 bytes, the size picked
    // by the input's first byte.
    let chunk = data.first().map_or(1, |b| usize::from(*b % 64) + 1);
    let mut acc: Vec<u8> = Vec::with_capacity(data.len());
    let (mut pos, mut seen, mut failed) = (0, 0, None);
    'outer: for piece in data.chunks(chunk) {
        acc.extend_from_slice(piece);
        loop {
            match decode(&acc[pos..]) {
                Ok(Decoded::Complete { frame, len }) => {
                    assert_eq!(Some(&frame), frames.get(seen));
                    seen += 1;
                    pos += len;
                }
                Ok(Decoded::Incomplete { needed }) => {
                    assert!(needed > 0);
                    assert!(acc.len() - pos + needed <= MAX_FRAME_LEN);
                    break;
                }
                Err(e) => {
                    failed = Some(e);
                    break 'outer;
                }
            }
        }
    }
    assert_eq!(seen, frames.len());
    assert_eq!(failed, end);
});
