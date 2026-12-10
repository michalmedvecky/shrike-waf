//! Model bundles into the ML engine's load checks that run before ONNX
//! Runtime (contract C6 checks 2 to 14a, then 15): the tar reader, the
//! manifest, the ONNX protobuf pre-check and the vectors. They must never
//! panic, and every failure must carry a code and a bounded message.
//!
//! Input format: the first byte picks the mode.
//! - Even: the rest is the bundle file itself (the tar reader's input).
//! - Odd: the rest is `manifest`, `model` and `vectors`, each prefixed by
//!   its length as a little-endian u32 (the last one takes what remains),
//!   written into a canonical bundle with a fixed model card, so that the
//!   fuzzer reaches the checks behind the tar checksums. The seeds (written
//!   by `scripts/check fuzz` from testdata/model-bundle) use this mode.
#![no_main]

use engine_ml::bundle::{self, MAX_MESSAGE_BYTES};
use libfuzzer_sys::fuzz_target;

fn take<'a>(data: &mut &'a [u8], last: bool) -> &'a [u8] {
    if last {
        return std::mem::take(data);
    }
    if data.len() < 4 {
        return std::mem::take(data);
    }
    let n = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let rest = &data[4..];
    let n = n.min(rest.len());
    let (part, rest) = rest.split_at(n);
    *data = rest;
    part
}

/// One ustar entry: header, data, zero padding.
fn entry(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, mut rest)) = data.split_first() else {
        return;
    };
    let bundle = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        let manifest = take(&mut rest, false);
        let model = take(&mut rest, false);
        let vectors = take(&mut rest, true);
        let mut out = Vec::new();
        entry(&mut out, "manifest.json", manifest);
        entry(&mut out, "model.onnx", model);
        entry(&mut out, "vectors.jsonl", vectors);
        entry(&mut out, "MODEL_CARD.md", b"# Fuzz\n");
        out.extend_from_slice(&[0u8; 1024]);
        out
    };
    if let Err(e) = bundle::precheck(&bundle) {
        let m = e.message();
        assert!(m.starts_with(e.code.as_str()));
        assert!(m.len() <= MAX_MESSAGE_BYTES);
    }
});
