//! Anything that decodes re-encodes to bytes that decode to the same frame,
//! and the encoding is canonical: encoding the re-decoded frame gives the
//! same bytes again. The one exception is a BLOCK or DECEIVE verdict with a
//! status a daemon must not send (C2 rule 17): it decodes, and the encoder
//! refuses it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shrike_proto::{Action, Decoded, EncodeError, Payload, Verdict, decode};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Decoded::Complete { frame, len }) = decode(rest) {
        rest = &rest[len..];
        let n = match frame.encoded_len() {
            Ok(n) => n,
            Err(EncodeError::BadBlockStatus) => {
                let Payload::Verdict(v) = frame.payload else {
                    panic!("BadBlockStatus for a non-VERDICT frame: {frame:?}")
                };
                assert!(matches!(v.action, Action::Block | Action::Deceive));
                assert!(!Verdict::is_block_status(v.status));
                assert_eq!(v.block_status(), Verdict::FALLBACK_BLOCK_STATUS);
                continue;
            }
            Err(e) => panic!("a decoded frame does not encode: {e:?} {frame:?}"),
        };
        // Trailing bytes and unknown flag bits are dropped, never added.
        assert!(n <= len);
        let mut buf = vec![0u8; n];
        assert_eq!(frame.encode(&mut buf), Ok(n));
        match decode(&buf) {
            Ok(Decoded::Complete {
                frame: again,
                len: m,
            }) => {
                assert_eq!(m, n);
                assert_eq!(again, frame);
                let mut buf2 = vec![0u8; n];
                assert_eq!(again.encode(&mut buf2), Ok(n));
                assert_eq!(buf, buf2);
            }
            other => panic!("re-encoded frame does not decode: {other:?}"),
        }
    }
});
