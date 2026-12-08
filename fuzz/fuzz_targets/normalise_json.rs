//! Arbitrary JSON bodies into the normaliser. It must never panic and must
//! keep the invariants of contract C5.
#![no_main]

use libfuzzer_sys::fuzz_target;

mod normaliser;

fuzz_target!(|data: &[u8]| {
    let headers = vec![(b"Content-Type".to_vec(), b"application/json".to_vec())];
    normaliser::check(normaliser::request(b"/", headers), data);
});
