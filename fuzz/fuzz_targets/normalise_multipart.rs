//! Arbitrary multipart bodies into the normaliser. The first line of the
//! input is appended to `multipart/form-data; ` as the content type's
//! parameters (such as `boundary=B`); the rest is the body. The normaliser
//! must never panic and must keep the invariants of contract C5.
#![no_main]

use libfuzzer_sys::fuzz_target;

mod normaliser;

fuzz_target!(|data: &[u8]| {
    let (params, body) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &b""[..]),
    };
    let mut ct = b"multipart/form-data; ".to_vec();
    ct.extend_from_slice(params);
    let headers = vec![(b"Content-Type".to_vec(), ct)];
    normaliser::check(normaliser::request(b"/", headers), body);
});
