//! Anything that decodes re-encodes to bytes that decode to the same frame,
//! and the encoding is canonical: encoding the re-decoded frame gives the
//! same bytes again.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shrike_proto::{Decoded, decode};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Decoded::Complete { frame, len }) = decode(rest) {
        let n = frame.encoded_len().expect("a decoded frame encodes");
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
        rest = &rest[len..];
    }
});
