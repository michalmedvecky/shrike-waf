# shrike-proto

The connector protocol codec, version 1. Owner: team 1. The protocol is
specified in section 5 of the [spec](../../dev-docs/spec/spec.md); the
clarifications this crate implements are in
[contract C2](../../dev-docs/contracts/connector-protocol.md).

The daemon (`shriked`) and the nginx connector both link this crate, so it is
`#![no_std]`, needs no `alloc`, has no dependencies and cannot panic on any
input (clippy denies indexing, `unwrap`, panics and unchecked arithmetic in
the crate).

## API

| Item | Use |
| --- | --- |
| `decode(buf)` | Streaming decode of the frame at the front of `buf`: `Decoded::Complete { frame, len }`, or `Decoded::Incomplete { needed }`, or a `DecodeError`. |
| `decode_frame(buf)` | The same for a buffer that must hold the whole frame: a partial frame is `DecodeError::Truncated`. |
| `decode_header(buf)` | Validates just the 16-byte header (`FrameHeader`). |
| `Frame { stream_id, payload }` | A frame. `Payload` has one variant per frame type, plus `Extension` for types `0x80` and up. |
| `Frame::encoded_len()`, `Frame::encode(&mut buf)` | Encode into a caller's buffer. A short buffer gives `EncodeError::BufferTooSmall { needed }`. |
| `ReqHeadersEncoder` | Encode REQ_HEADERS one header at a time (`new`, `push`, `finish`), straight from the web server's header list, without building a pairs array first. |
| `Frame::header()`, `FrameHeader::encode()` | The validated header of a frame, and its 16 bytes. Send a REQ_BODY with vectored I/O as `[header bytes, body slice]` instead of copying the body. `FrameHeader::encode` does not validate, so tests can build malformed frames with it. |
| `Headers::from_pairs`, `Headers::iter` | REQ_HEADERS header fields: build from pairs to encode; iterate a decoded frame's headers. |
| `Verdict::block_status()` | The status to block with: the verdict's status if it is 400 to 599 and not 444, otherwise 403 (C2 rule 17). |
| `Action`, `ErrorCode`, `HttpVersion`, `Address` | Field values. `Address` is `Option<SocketAddr>`, `None` for a Unix socket. |

Decoded frames borrow every byte string from the input buffer: nothing is
copied or allocated. Byte strings are `&[u8]`; the protocol does not require
UTF-8. Decoding a typical REQ_HEADERS frame (884 bytes, 12 headers) and
iterating its headers takes about 110 ns on an Apple M2 laptop (indicative,
not a `shrike-bench` result).

## How the daemon and the connector use it

A reader keeps one receive buffer per connection:

```rust
use shrike_proto::{decode, Decoded, Payload};

loop {
    match decode(&buf[start..end])? {
        Decoded::Complete { frame, len } => {
            match frame.payload {
                Payload::Verdict(v) => { /* act on v for frame.stream_id */ }
                Payload::Extension { .. } => {} // unknown extensions are ignored
                _ => { /* ... */ }
            }
            start += len;
        }
        // Read at least `needed` more bytes from the socket, then retry.
        Decoded::Incomplete { needed } => break,
    }
}
```

- The header is checked as soon as 16 bytes are there, so a buffer of
  `MAX_FRAME_LEN` (16 bytes + 1 MiB) always suffices for one frame.
- Every receiver, the connector included, must accept any valid frame up
  to that size: a later daemon may send an extension frame or a VERDICT
  with appended fields that is larger than anything version 1 sends, and
  spec 5.5 says to ignore what is not understood, not to drop the
  connection. A receiver that wants a smaller buffer can call
  `decode_header` and skip the `payload_len` bytes of an extension type it
  does not know without buffering them; it must still be able to take in
  a known frame of up to 1 MiB.
- On any `DecodeError`, close the connection: the byte stream cannot be
  resynchronised (spec 11.2 case 9). The daemon may first send ERROR
  `PROTOCOL_ERROR` on stream 0.
- To send, build a `Frame` and call `encode` into the send buffer. The
  encoder refuses frames the decoder would reject, and also a BLOCK or
  DECEIVE verdict with a status outside 400 to 599 (or 444), which the
  decoder accepts.

The codec checks single frames only. The session rules of spec 5.4 (HELLO
first, version negotiation, which side may send which frame, increasing
stream ids, what may follow NEED_BODY, the stream limit) and the timeouts
and connection limit in C2 belong to the daemon and the connector.

## C interface

The crate forbids `unsafe` and its types (borrowed slices, enums with
data) are not FFI types. If the nginx module falls back to C (spec 8.1),
its header will come from a separate `shrike-proto-ffi` crate that wraps
this one, so that this crate stays free of `unsafe`.

## Tests

- `src/tests.rs`: unit tests for the encoder's checks and the helpers.
- `tests/golden.rs`: every golden frame in
  [`testdata/proto/`](../../testdata/proto/README.md).
- `tests/property.rs`: seeded round-trip and mutation tests.
- `fuzz/` at the repository root: cargo-fuzz targets `decode` and
  `roundtrip`, run with `scripts/check fuzz [seconds] [target...]`
  (needs the pinned nightly toolchain and cargo-fuzz, see `scripts/check`).
- `scripts/check nostd` builds the crate for `thumbv7em-none-eabihf`, a
  target without the standard library.
