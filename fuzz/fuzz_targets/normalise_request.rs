//! Arbitrary requests into the normaliser: URL decoding, query, headers,
//! cookies and form bodies. The input is the target on the first line, then
//! `name:value` header lines, then an empty line and the body. The
//! normaliser must never panic and must keep the invariants of contract C5.
#![no_main]

use libfuzzer_sys::fuzz_target;

mod normaliser;

fuzz_target!(|data: &[u8]| {
    let mut lines = data.split(|&b| b == b'\n');
    let target = lines.next().unwrap_or_default();
    let mut headers = Vec::new();
    let mut consumed = target.len() + 1;
    for line in lines.by_ref() {
        consumed += line.len() + 1;
        if line.is_empty() {
            break;
        }
        let (name, value) = match line.iter().position(|&b| b == b':') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (line, &b""[..]),
        };
        headers.push((name.to_vec(), value.to_vec()));
    }
    let body = data.get(consumed..).unwrap_or_default();
    normaliser::check(normaliser::request(target, headers), body);
});
