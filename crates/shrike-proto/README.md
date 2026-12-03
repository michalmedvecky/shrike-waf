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
| `Headers::from_pairs`, `Headers::iter` | REQ_HEADERS header fields: build from pairs to encode; iterate a decoded frame's headers. |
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
  `MAX_FRAME_LEN` (16 bytes + 1 MiB) always suffices for one frame. A
  connector that only receives HELLO_ACK, VERDICT, PING, PONG and ERROR can
  use a much smaller buffer and treat a larger declared length as a
  protocol error.
- On any `DecodeError`, close the connection: the byte stream cannot be
  resynchronised (spec 11.2 case 9). The daemon may first send ERROR
  `PROTOCOL_ERROR` on stream 0.
- To send, build a `Frame` and call `encode` into the send buffer. The
  encoder refuses frames the decoder would reject.

The codec checks single frames only. The session rules of spec 5.4 (HELLO
first, which side may send which frame, increasing stream ids, what may
follow NEED_BODY, the stream limit) belong to the daemon and the connector.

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
