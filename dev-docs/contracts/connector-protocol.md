# C2: connector protocol

Status: draft for P1 (work package W2, issue #13). Owner: team 1.

Section 5 of the [spec](../spec/spec.md) is the source of truth for the
protocol between connectors and `shriked`. This page records what the spec
leaves open and how version 1 fills it, the error code table, the golden
frame format and the rules for changing the protocol. The reference
implementation is [`crates/shrike-proto`](../../crates/shrike-proto/README.md);
its behaviour and the golden frames in
[`testdata/proto/`](../../testdata/proto/README.md) match this page.

Items marked **(gap fill)** add something the spec does not say. They need
the product owner's confirmation (spec 14.4) before C2 is final; until then
they bind the implementations as written here.

## Clarifications of spec 5

### Framing and lengths

1. **Limits are inclusive.** "Max 1 MiB" means a payload of up to 1048576
   bytes; "at most 64 KiB" means a REQ\_BODY payload of up to 65536 bytes.
2. **Header checks come first.** A receiver validates the 16-byte header as
   soon as it has it, before reading the payload: payload length, then the
   reserved bytes, then the frame type, then the stream id, then the
   REQ\_BODY length. A reader therefore never buffers more than
   16 bytes + 1 MiB per frame, and every implementation reports the same
   error for the same bytes.
3. **Any malformed frame closes the connection**: after a framing error the
   byte stream cannot be resynchronised. Pass condition for spec 11.2
   case 9: once the daemon has received a malformed header, or the whole
   of a malformed frame, it closes that connection (within 100 ms in the
   test environment). Before closing it MAY send ERROR `PROTOCOL_ERROR` on
   stream 0; this is optional, and tests accept both. Every other
   connection is unaffected: its streams in flight still get their
   VERDICT.
4. **Byte strings are opaque (gap fill).** `str16` and `str32` carry bytes,
   not text: no UTF-8 requirement, no terminator. Header names keep the case
   and order the web server received them in. The request target is sent as
   received from the client, not normalised; normalising is the daemon's job
   (spec 3.2), and sending raw bytes keeps the daemon from parsing a
   different request than the application (spec 12.1).
5. **The transaction id is not an integer (gap fill).** The 16 bytes of the
   VERDICT transaction id are the ULID's standard binary form, most
   significant byte first. The little-endian rule of spec 5.2 applies to
   integers only.

### Stream ids

6. **Which frames use stream 0 (gap fill).** HELLO and HELLO\_ACK MUST use
   stream 0. REQ\_HEADERS, REQ\_BODY, VERDICT and ABORT MUST use a non-zero
   stream. PING, PONG and ERROR MAY use any stream; ERROR on stream 0 is
   fatal for the connection, ERROR on another stream ends that stream.
   Extension frames may use any stream. A frame on a stream its type does
   not allow is a malformed frame (`invalid_stream_id`).
7. A PONG carries the stream id and the 8 bytes of the PING it answers.

The codec checks rules 6 and the frame layout. The session rules of spec
5.4 (HELLO first, who sends what, increasing stream ids, the stream limit)
are checked by the daemon and the connector, not by the codec.

### HELLO and versions

8. **What never changes (gap fill).** So that peers of different versions
   can always read each other's handshake and errors, these are frozen in
   every protocol version:
   - the 16-byte frame header (spec 5.2);
   - the type numbers 0x01 HELLO, 0x02 HELLO\_ACK and 0x7F ERROR;
   - the layouts of HELLO, HELLO\_ACK and ERROR (`code` u16, `message`
     str16). Later versions may only append fields to them.

   A decoder accepts any version number in HELLO and HELLO\_ACK, and
   ignores bytes appended to them (spec 5.5).
9. **Version negotiation (gap fill).** Spec 13.2 requires that the daemon
   and the module can be upgraded in either order, so:
   - HELLO carries the highest version the connector speaks.
   - The daemon answers HELLO\_ACK with
     `min(HELLO version, highest version the daemon speaks)`. Both sides
     speak that version from then on.
   - Only when there is no common version (the HELLO version is below the
     lowest the daemon speaks) does the daemon answer ERROR
     `UNSUPPORTED_VERSION` on stream 0 and close the connection.
   - A connector accepts any HELLO\_ACK version it speaks (at most its own)
     and uses it. Otherwise it closes the connection and applies its fail
     mode.

   A version 1 daemon therefore answers every HELLO with version 1 or
   higher with HELLO\_ACK version 1, and HELLO version 0 with
   `UNSUPPORTED_VERSION`. The codec decodes any version; negotiating is
   the job of the daemon and the connector.

### Addresses

10. **Family 0 means "no address" (gap fill).** When the socket has no IP
    address, for example when nginx listens on a Unix socket, the address
    is the single family byte 0, followed by no address bytes and no port.
    The peer and the client address may each be family 0 independently
    (the client address can still be an IP from real-IP processing). Any
    family other than 0, 4 and 6 is a malformed frame.
11. **Byte order of addresses (gap fill).** The 4 or 16 address bytes are
    in network order, exactly as in `struct in_addr` and `struct in6_addr`
    (192.0.2.10 is `c0 00 02 0a`). The port is a little-endian u16 like
    every other integer (51334 is `86 c8`). A C connector copies the
    address as it is and converts the port with `ntohs` first.
    IPv6 flow info and scope id are not carried.

### REQ\_HEADERS and REQ\_BODY

12. HTTP version is exactly one of 10, 11, 20, 30; anything else is a
    malformed frame.
13. Content length is -1 (unknown) or 0 and above; anything below -1 is a
    malformed frame. The codec does not cross-check it with the "no body"
    flag or with the bytes sent in REQ\_BODY; the daemon may.
14. The header count is validated against the payload: every header must
    lie inside the payload.
15. A REQ\_BODY payload is all body: the trailing-bytes rule does not apply
    to it. An empty REQ\_BODY with the "last" flag is valid.

### VERDICT

16. **Unused fields are 0 (gap fill).** For ALLOW and NEED\_BODY the sender
    puts HTTP status 0, and receivers ignore the status. For every action
    except NEED\_BODY the sender puts body limit 0, and receivers ignore it.
17. **BLOCK status (gap fill).** The daemon sends BLOCK only with a status
    from 400 to 599, except 444 (nginx closes the connection without a
    response for 444, which is the `drop` action of spec 15.9 and must not
    happen by accident). The same holds for DECEIVE, which an MVP connector
    treats as BLOCK. The codec's encoder refuses anything else. The decoder
    accepts any status, so that a bad value is not a framing error; a
    connector that receives a BLOCK, or an action it treats as BLOCK, with
    any other status uses 403.
18. Score is 0 to 100 inclusive; above 100 is a malformed frame.
19. **Unknown actions decode (spec 5.3).** Any action other than 0 to 3
    decodes; it is not a malformed frame. A connector treats every action
    it does not implement, including 3 `DECEIVE` until spec 15.9 is built,
    as BLOCK with the status given (falling back to 403 as in rule 17).

The reason is free text for logs (`$shrike_reason` in nginx); connectors
do not interpret it. It is the deciding engine's reason
(`<engine>.<code>`, C4), empty when no engine decided, or one of the
daemon's own reasons, which do not follow `<engine>.<code>`:

- `deadline`, `engine_error`, `overloaded`: the site's fail mode applied
  (C4 failure reasons);
- `unknown_site`: ALLOW, because the site name has no Site and there is
  no Site `default`, so the request was not inspected.

### ERROR

20. **Error codes (gap fill).** Spec 5.4 names `OVERLOADED` but gives no
    numbers. Version 1 defines:

    | Code | Name | Sent by | Meaning |
    | --- | --- | --- | --- |
    | 0 | (none) | never | Not used, so that a zeroed field is not a valid code. |
    | 1 | `PROTOCOL_ERROR` | either | A malformed frame, or a frame that breaks the session rules of spec 5.4 (for example REQ\_BODY without NEED\_BODY). On stream 0 the sender closes the connection. |
    | 2 | `UNSUPPORTED_VERSION` | daemon | No common protocol version (rule 9). Always on stream 0, then the connection closes. |
    | 3 | `OVERLOADED` | daemon | The daemon is over its stream limit or shedding load (spec 5.4 step 6). |
    | 4 | `INTERNAL` | daemon | The daemon failed internally while handling the stream. |
    | 5 | `SHUTTING_DOWN` | daemon | Per stream only: the answer to a REQ\_HEADERS that arrives while the daemon is stopping gracefully. It tells the connector to start reconnecting rather than count the stream as overload. |

    The connector applies its fail mode to a stream that ends with any
    ERROR (spec 8.4).
21. **ERROR on stream 0 is always fatal** for the connection (spec 5.3),
    whatever its code. There is no "drain" state on a connection: during a
    graceful stop the daemon answers new streams with `SHUTTING_DOWN`,
    lets the streams already running get their VERDICT, then closes the
    connection. The connector reconnects with backoff, as after any close
    (spec 8.4).
22. **Unknown error codes (gap fill)** are handled like any ERROR: fatal for
    the stream, or for the connection on stream 0. They are not a malformed
    frame. New codes are added to this table without a version change.
23. After sending ERROR on a stream, the sender sends nothing more on it. A
    daemon that receives ERROR on a stream from a connector drops the
    stream as for ABORT.

### Stream limit

24. **HELLO\_ACK max concurrent streams (gap fill).** The daemon always
    sends at least 1. A connector treats 0 as 1.

## Forward compatibility (spec 5.5)

A version 1 receiver:

- ignores frames of an extension type (`0x80` to `0xFF`) it does not know,
  on any stream, whatever their size up to the 1 MiB limit. A receiver
  must be able to take in, or skip, any frame up to 16 bytes + 1 MiB; it
  may not treat a smaller limit of its own as a protocol error;
- ignores bytes after the last field it knows in a payload;
- **ignores flag bits it does not know (gap fill).** Senders set them to 0.
  A flag defined later MUST be safe for an older receiver to ignore; a
  flag that changes how the payload is read needs a new protocol version;
- treats unknown VERDICT actions as BLOCK and unknown ERROR codes as fatal
  for their scope (above).

Types `0x30` and `0x31` are reserved for a later version and are a
malformed frame in version 1, as is any other type below `0x80` that
version 1 does not define. Any change not covered by these rules needs a
new protocol version.

## Session requirements for W5 and W8

The codec checks single frames. These requirements are on the daemon
(W5), and where noted on the connector (W8); they are not codec behaviour.
They bound memory (spec 12.1) and give failure case 9 a pass condition for
a peer that sends half a frame and then nothing. Proposed defaults, to be
confirmed in the daemon configuration contract (C4):

| Requirement | Proposed default | Why |
| --- | --- | --- |
| HELLO must arrive within a time after accept, or the daemon closes the connection | 5 s | A connection that never says HELLO holds a slot and a buffer. |
| Once the first byte of a frame has arrived, the rest must arrive within a time, or the receiver closes the connection | 5 s | A partial frame can pin up to 16 bytes + 1 MiB. The connector applies the same rule to the daemon, with its fail mode for the streams in flight. |
| Connections the daemon accepts at once; beyond it, new connections are closed at once | 256 | Bounds the receive buffers to 256 × (16 bytes + 1 MiB). A connector opens one connection per worker by default (spec 5.1). |

The session rules of spec 5.4 (HELLO first, which side sends which frame,
increasing stream ids, what may follow NEED\_BODY, `max_streams`) are
enforced by the daemon and the connector and answered with ERROR
`PROTOCOL_ERROR`.

## Golden frames

`testdata/proto/valid/*.json` hold byte sequences with their decoded
meaning, `testdata/proto/invalid/*.json` invalid byte sequences with a
stable error name. The format, the error names and the streaming rule are
described in [`testdata/proto/README.md`](../../testdata/proto/README.md).
Every implementation of the protocol, including a connector written in
another language, MUST pass them (spec 5.6). The files are generated by
`testdata/proto/generate.py`, an implementation independent of the Rust
codec, and CI fails if the committed files differ from its output; a
change to a case is a change to this contract.

## A C interface

If the nginx module falls back to C (spec 8.1), its C header will come
from a separate `shrike-proto-ffi` crate that wraps this one. That keeps
`shrike-proto` free of `unsafe` (`#![forbid(unsafe_code)]`).

## Open questions

Not filled by W2; for the product owner and the W8 developer:

1. **HTTP/2 and HTTP/3 requests.** Which values go into method, target and
   the header list (`:authority` as a `host` header? pseudo-headers left
   out?). Proposal: nginx's decoded request line and headers, as for
   HTTP/1.1 (spec 8.5 says the module sees requests after nginx decodes
   them), with `:authority` sent as `host` when there is no `host` header.

## Changing this contract

- C2 is owned by the team 1 lead. A change needs approval from the lead of
  every team that consumes it: team 1 (daemon and nginx connector), team 5
  (protocol tests), and the owners of any further connector (spec 15.8).
- A change to spec 5 needs the architect's approval (spec 14.4) and goes to
  the product owner when it changes a public interface: the wire format,
  the error codes, or the golden frame format.
- A change lands together with its golden frames and the codec in one pull
  request. Changes that break the compatibility rules above need a new
  protocol version.
