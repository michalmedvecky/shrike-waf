# Golden frames for the connector protocol

Byte sequences with their decoded meaning (`valid/`) and invalid sequences
with the expected error (`invalid/`), for protocol version 1 (spec 5.6). Every
implementation of the protocol must pass them: the Rust codec in
`crates/shrike-proto` runs them in `tests/golden.rs`, and a connector written
in another language should run them too. The protocol and its clarifications
are in [the C2 contract](../../dev-docs/contracts/connector-protocol.md).

The files are written by `generate.py` (Python 3, standard library only), a
second implementation of spec 5 kept apart from the Rust codec so that the
golden frames do not inherit its mistakes. Change or add cases in the script
and run `python3 testdata/proto/generate.py`; do not edit the JSON by hand.
`scripts/check golden`, part of `scripts/check all` and CI, regenerates the
files into a temporary directory and fails if they differ from the
committed ones.

## Valid cases: `valid/<name>.json`

```json
{
  "name": "verdict-block",
  "description": "BLOCK with status 403 and a reason",
  "hex": "2100000020000000010000000000000001930101938f4a6c...",
  "frame": { "type": "VERDICT", "stream_id": 1, "action": 1, "status": 403, "...": "..." }
}
```

| Key | Meaning |
| --- | --- |
| `name` | The file name without `.json`. |
| `description` | What the case shows. |
| `hex` | The whole frame, header included. See [Bytes](#bytes). |
| `frame` | The decoded meaning, below. |
| `canonical` | Optional, default `true`. `false` marks a tolerance case: it decodes to `frame`, but encoding `frame` gives a shorter or different byte sequence (trailing payload bytes, unknown flag bits). |
| `encode`, `encode_error` | Optional. `"encode": "refused"` marks a frame that decodes but that an encoder must refuse to send, with the encoder's stable error name in `encode_error` (today only `bad_block_status`: a BLOCK status a daemon must not send, C2 rule 17). Such a case has no `canonical` key. |

A test of a valid case checks that:

1. Decoding `hex` succeeds, consumes all of it and gives `frame`.
2. Encoding `frame`:
   - with `"encode": "refused"`, fails with `encode_error`;
   - with `"canonical": false`, succeeds and gives other bytes that decode
     to `frame`;
   - otherwise gives exactly `hex`.
3. In streaming mode, every prefix of `hex` is incomplete: before 16 bytes
   it needs the rest of the header, after that the rest of the frame.

## Invalid cases: `invalid/<name>.json`

```json
{
  "name": "score-101",
  "description": "VERDICT score 101",
  "hex": "...",
  "error": "score_out_of_range"
}
```

| Key | Meaning |
| --- | --- |
| `name`, `description`, `hex` | As for valid cases. `hex` may hold more than one frame. |
| `frames` | Optional, default empty. Meanings of the valid frames at the start of `hex`, in order. |
| `error` | The stable name of the error. |

Decoding `hex` as a complete buffer must give the `frames`, one after the
other, and then fail with `error` on the bytes that remain. The errors with
their stable names:

| `error` | Meaning |
| --- | --- |
| `truncated` | The buffer ends before the frame does. |
| `payload_too_large` | The header declares more than 1 MiB (1048576 bytes) of payload. |
| `reserved_not_zero` | Header bytes 6 and 7 are not zero. |
| `reserved_type` | Type 0x30 or 0x31, reserved in version 1. |
| `unknown_type` | A type below 0x80 that version 1 does not define. |
| `invalid_stream_id` | HELLO or HELLO_ACK on a non-zero stream; REQ_HEADERS, REQ_BODY, VERDICT or ABORT on stream 0. |
| `bad_magic` | HELLO does not start with `SWAF`. |
| `bad_address_family` | An address family byte other than 0, 4 or 6. |
| `short_payload` | A field, string or header runs past the end of the payload. |
| `body_too_large` | REQ_BODY payload longer than 64 KiB (65536 bytes). |
| `score_out_of_range` | VERDICT score above 100. |
| `bad_http_version` | REQ_HEADERS HTTP version other than 10, 11, 20, 30. |
| `bad_content_length` | REQ_HEADERS content length below -1. |

Header errors are checked as soon as the 16 header bytes are present, in the
order payload length, reserved bytes, type, stream id, REQ_BODY length, and
before the payload is needed. A case whose `hex` is only a header (such as
`payload-too-large`) therefore fails with the header's error, not with
`truncated`. Payload fields are checked in payload order. The `order-*`
cases have two defects each and pin this order: the first check wins.

**Streaming mode.** A streaming decoder does not report `truncated`: for the
`truncated` cases it reports, after any `frames`, that more bytes are
needed. For every other case it gives the same frames and then the same
error as the complete-buffer decoder.

## Frame meaning

Every `frame` has `type` (the frame type name from spec 5.3, or `EXTENSION`)
and `stream_id`. Stream ids are unsigned 64-bit and some cases use
18446744073709551615, so parse them as u64, not as a double. The other keys
by type:

| `type` | Keys |
| --- | --- |
| `HELLO` | `version`, `connector_kind`, `connector_version`, `server_version`, `pid`. The magic is implied. |
| `HELLO_ACK` | `version`, `daemon_version`, `instance_id`, `max_streams` |
| `REQ_HEADERS` | `no_body` (flag bit 0), `tls` (flag bit 1), `site`, `peer`, `client`, `server_port`, `http_version` (10, 11, 20 or 30), `method`, `target`, `content_length` (-1 if unknown), `headers` (list of `[name, value]`) |
| `REQ_BODY` | `last` (flag bit 0), `truncated` (flag bit 1), `data` |
| `VERDICT` | `action` (number: 0 ALLOW, 1 BLOCK, 2 NEED_BODY, 3 DECEIVE, others unknown), `status`, `id` (32 hex digits, the 16 bytes in wire order), `score`, `reason`, `body_limit` |
| `ABORT` | none |
| `PING`, `PONG` | `data` (8 bytes) |
| `ERROR` | `code` (number), `message` |
| `EXTENSION` | `ext_type` (0x80 to 0xFF, as a number), `flags` (number), `payload` |

Addresses (`peer`, `client`) are `null` for family 0 (no address, for example
a Unix socket), `"192.0.2.10:51334"` for IPv4 and `"[2001:db8::1]:443"` for
IPv6.

Flag bits a type does not define are not part of the meaning. For
`EXTENSION`, `flags` holds all eight bits as received.

## Bytes

Long runs would make the files huge (one case has a 1 MiB payload), so byte
strings have a compact form.

**`hex`** is either a string of hex digits, or a list of segments that are
concatenated. A segment is a string of hex digits, or
`{"repeat": "<hex>", "count": n}`: the bytes of `<hex>` repeated `n` times.

**Byte fields in `frame`** (strings, `data`, `payload`, header names and
values) are one of:

- a JSON string: its UTF-8 bytes;
- `{"hex": "<hex>"}`: arbitrary bytes, for values that are not UTF-8;
- `{"repeat": "<text>", "count": n}`: the UTF-8 bytes of `<text>` repeated
  `n` times.

The protocol treats all of these as opaque bytes; a JSON string is only a
readable way to write them.
