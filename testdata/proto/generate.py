#!/usr/bin/env python3
"""Writes the golden frames in testdata/proto/valid and testdata/proto/invalid.

This is a second implementation of spec section 5, independent of the Rust
codec, so that the golden frames do not inherit the codec's mistakes. The
format of the files is described in README.md next to this script.

Usage: python3 testdata/proto/generate.py [output directory]
(standard library only)

The generator removes and rewrites every *.json file in valid/ and invalid/
under the output directory, by default the directory of this script.
Change a case here, never in the JSON files: CI regenerates them and fails
if they differ (scripts/check golden).
"""

import ipaddress
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
MIB = 1 << 20
KIB64 = 1 << 16

HELLO, HELLO_ACK, REQ_HEADERS, REQ_BODY, VERDICT = 0x01, 0x02, 0x10, 0x11, 0x20
ABORT, PING, PONG, ERROR = 0x40, 0x50, 0x51, 0x7F
TYPE_NAMES = {
    HELLO: "HELLO", HELLO_ACK: "HELLO_ACK", REQ_HEADERS: "REQ_HEADERS",
    REQ_BODY: "REQ_BODY", VERDICT: "VERDICT", ABORT: "ABORT", PING: "PING",
    PONG: "PONG", ERROR: "ERROR",
}
TX_ID = bytes.fromhex("01938f4a6c7e7b2c9d1e5f60718293a4")


# --- byte values in the meaning -------------------------------------------

class Rep:
    """A byte string made of `text` repeated `count` times."""

    def __init__(self, text, count):
        self.text, self.count = text, count

    def bytes(self):
        return self.text.encode() * self.count

    def json(self):
        return {"repeat": self.text, "count": self.count}


class Hex:
    """Arbitrary bytes, shown as hex in the meaning."""

    def __init__(self, data):
        self.data = data

    def bytes(self):
        return self.data

    def json(self):
        return {"hex": self.data.hex()}


def b(v):
    return v.encode() if isinstance(v, str) else v.bytes()


def j(v):
    return v if isinstance(v, str) else v.json()


# --- encoder ----------------------------------------------------------------

def u8(n): return struct.pack("<B", n)
def u16(n): return struct.pack("<H", n)
def u32(n): return struct.pack("<I", n)
def u64(n): return struct.pack("<Q", n)
def i64(n): return struct.pack("<q", n)
def str16(v): return u16(len(b(v))) + b(v)
def str32(v): return u32(len(b(v))) + b(v)


def header(length, ty, flags, stream, reserved=0):
    return u32(length) + u8(ty) + u8(flags) + u16(reserved) + u64(stream)


def frame(ty, payload, stream=0, flags=0):
    return header(len(payload), ty, flags, stream) + payload


def address(a):
    if a is None:
        return u8(0)
    host, port = a.rsplit(":", 1)
    ip = ipaddress.ip_address(host.strip("[]"))
    return u8(ip.version) + ip.packed + u16(int(port))


def encode(m):
    """Encodes a meaning (the "frame" object of a case) into bytes."""
    t = m["type"]
    s = m["stream_id"]
    if t == "HELLO":
        p = (b"SWAF" + u16(m["version"]) + str16(m["connector_kind"])
             + str16(m["connector_version"]) + str16(m["server_version"]) + u32(m["pid"]))
        return frame(HELLO, p, s)
    if t == "HELLO_ACK":
        p = (u16(m["version"]) + str16(m["daemon_version"]) + str16(m["instance_id"])
             + u32(m["max_streams"]))
        return frame(HELLO_ACK, p, s)
    if t == "REQ_HEADERS":
        p = (str16(m["site"]) + address(m["peer"]) + address(m["client"])
             + u16(m["server_port"]) + u8(m["http_version"]) + str16(m["method"])
             + str32(m["target"]) + i64(m["content_length"]) + u16(len(m["headers"])))
        for name, value in m["headers"]:
            p += str16(name) + str32(value)
        flags = (1 if m["no_body"] else 0) | (2 if m["tls"] else 0)
        return frame(REQ_HEADERS, p, s, flags)
    if t == "REQ_BODY":
        flags = (1 if m["last"] else 0) | (2 if m["truncated"] else 0)
        return frame(REQ_BODY, b(m["data"]), s, flags)
    if t == "VERDICT":
        p = (u8(m["action"]) + u16(m["status"]) + bytes.fromhex(m["id"]) + u8(m["score"])
             + str16(m["reason"]) + u32(m["body_limit"]))
        return frame(VERDICT, p, s)
    if t == "ABORT":
        return frame(ABORT, b"", s)
    if t in ("PING", "PONG"):
        return frame(PING if t == "PING" else PONG, b(m["data"]), s)
    if t == "ERROR":
        return frame(ERROR, u16(m["code"]) + str16(m["message"]), s)
    if t == "EXTENSION":
        return frame(m["ext_type"], b(m["payload"]), s, m["flags"])
    raise ValueError(t)


def to_json(m):
    """The meaning with byte values in their JSON form."""
    out = {}
    for k, v in m.items():
        if k == "headers":
            out[k] = [[j(n), j(x)] for n, x in v]
        elif isinstance(v, (Rep, Hex)):
            out[k] = v.json()
        else:
            out[k] = v
    return out


def hex_json(data):
    """Hex string, or segments with long runs of one byte compressed."""
    segs, i, plain = [], 0, bytearray()
    while i < len(data):
        k = i
        while k < len(data) and data[k] == data[i]:
            k += 1
        if k - i >= 64:
            if plain:
                segs.append(plain.hex())
                plain = bytearray()
            segs.append({"repeat": data[i:i + 1].hex(), "count": k - i})
        else:
            plain += data[i:k]
        i = k
    if plain:
        segs.append(plain.hex())
    if len(segs) == 1 and isinstance(segs[0], str):
        return segs[0]
    return segs


# --- cases ------------------------------------------------------------------

VALID, INVALID = [], []


def valid(name, description, m, raw=None, canonical=None, encode_error=None):
    """A valid case. `raw` overrides the bytes (tolerance cases).
    `encode_error` marks a frame that decodes but that an encoder refuses."""
    data = encode(m) if raw is None else raw
    case = {"name": name, "description": description, "hex": hex_json(data),
            "frame": to_json(m)}
    if encode_error:
        case["encode"] = "refused"
        case["encode_error"] = encode_error
    else:
        if canonical is None:
            canonical = raw is None
        if not canonical:
            case["canonical"] = False
    VALID.append(case)


def invalid(name, description, data, error, frames=()):
    """An invalid case. `frames` are meanings of valid frames at the start of
    `data` that decode before the error."""
    case = {"name": name, "description": description, "hex": hex_json(data)}
    if frames:
        case["frames"] = [to_json(m) for m in frames]
    case["error"] = error
    INVALID.append(case)


def hello(**kw):
    m = {"type": "HELLO", "stream_id": 0, "version": 1, "connector_kind": "nginx",
         "connector_version": "0.1.0", "server_version": "1.26.3", "pid": 4242}
    m.update(kw)
    return m


def req(**kw):
    m = {"type": "REQ_HEADERS", "stream_id": 1, "no_body": True, "tls": False,
         "site": "default", "peer": "192.0.2.10:51334", "client": "198.51.100.7:51334",
         "server_port": 80, "http_version": 11, "method": "GET",
         "target": "/search?q=shrike", "content_length": -1,
         "headers": [["Host", "example.com"], ["User-Agent", "curl/8.5.0"],
                     ["Accept", "*/*"]]}
    m.update(kw)
    return m


def verdict(**kw):
    m = {"type": "VERDICT", "stream_id": 1, "action": 0, "status": 0, "id": TX_ID.hex(),
         "score": 3, "reason": "", "body_limit": 0}
    m.update(kw)
    return m


def body(**kw):
    m = {"type": "REQ_BODY", "stream_id": 1, "last": False, "truncated": False,
         "data": "name=shrike&"}
    m.update(kw)
    return m


def build():
    # HELLO and HELLO_ACK
    valid("hello", "HELLO from an nginx connector", hello())
    valid("hello-empty-strings", "HELLO with every string empty and pid 0",
          hello(connector_kind="", connector_version="", server_version="", pid=0))
    valid("hello-max-string", "HELLO with a 65535-byte server version (largest str16)",
          hello(server_version=Rep("v", 65535), pid=0xFFFFFFFF))
    m = hello(version=2)
    valid("hello-version-2", "HELLO from a connector whose highest version is 2, with "
          "fields appended after pid. It decodes, the appended bytes are ignored, and a "
          "version 1 daemon answers HELLO_ACK version 1 (C2 rule 9)", m,
          raw=add_trailing(encode(m), b"\x05\x00extra\x01\x00\x00\x00"))
    m = hello()
    valid("hello-trailing-bytes", "HELLO with 4 bytes after pid: ignored (HELLO only "
          "grows by appending, C2 rule 8)", m, raw=add_trailing(encode(m), b"\xde\xad\xbe\xef"))
    valid("hello-ack", "HELLO_ACK from the daemon",
          {"type": "HELLO_ACK", "stream_id": 0, "version": 1, "daemon_version": "0.1.0",
           "instance_id": "web-01", "max_streams": 1024})
    ack = {"type": "HELLO_ACK", "stream_id": 0, "version": 1, "daemon_version": "0.1.0",
           "instance_id": "web-01", "max_streams": 1024}
    valid("hello-ack-trailing-bytes", "HELLO_ACK with 5 bytes after the known fields: "
          "they are ignored (spec 5.5)", ack, raw=add_trailing(encode(ack), b"\x01\x02\x03\x04\x05"))

    # REQ_HEADERS
    valid("req-headers-ipv4", "GET over HTTP/1.1 from IPv4 addresses, no body", req())
    valid("req-headers-ipv6-tls", "POST over HTTP/2 with TLS from IPv6 addresses and a "
          "known content length",
          req(stream_id=2, no_body=False, tls=True, peer="[2001:db8::1]:443",
              client="[2001:db8:0:1::abcd]:60000", server_port=443, http_version=20,
              method="POST", target="/login", content_length=27,
              headers=[["host", "example.com"],
                       ["content-type", "application/x-www-form-urlencoded"],
                       ["content-length", "27"]]))
    valid("req-headers-unix-socket", "HTTP/1.0 request on a Unix socket: both addresses "
          "use family 0 (no address), unknown content length, no headers",
          req(stream_id=3, no_body=False, peer=None, client=None, server_port=0,
              http_version=10, headers=[]))
    valid("req-headers-mixed-families", "HTTP/3 request: peer on a Unix socket, client "
          "IPv6 from real-IP processing",
          req(stream_id=4, peer=None, client="[::1]:8443", server_port=443, http_version=30,
              tls=True))
    valid("req-headers-empty-strings", "Every string empty, including one header with an "
          "empty name and value; content length 0",
          req(stream_id=5, site="", method="", target="", content_length=0,
              headers=[["", ""]]))
    valid("req-headers-binary", "Strings are opaque bytes: non-UTF-8 bytes in the target "
          "and a header value",
          req(stream_id=6, target=Hex(b"/caf\xe9?x=\xff\x00"),
              headers=[["X-Raw", Hex(b"\x80\xfe\x01")]]))
    valid("req-headers-max-str16", "Site, method and a header name of 65535 bytes "
          "(largest str16), the largest content length and the largest stream id",
          req(stream_id=0xFFFFFFFFFFFFFFFF, site=Rep("s", 65535), method=Rep("M", 65535),
              content_length=0x7FFFFFFFFFFFFFFF,
              headers=[[Rep("n", 65535), "v"]]))
    # Largest payload: fill the target so that the payload is exactly 1 MiB.
    base = len(encode(req(stream_id=7, target=""))) - 16
    valid("req-headers-max-payload", "REQ_HEADERS whose payload is exactly 1 MiB, the "
          "largest allowed, with a long request target in a str32",
          req(stream_id=7, target=Rep("a", MIB - base)))
    many = [[f"x-h{i}", str(i)] for i in range(300)]
    valid("req-headers-many-headers", "300 headers", req(stream_id=8, headers=many))
    m = req(stream_id=9, no_body=True, tls=True)
    raw = bytearray(encode(m))
    raw[5] = 0xFF
    valid("req-headers-unknown-flags", "Flags 0xFF: bits 0 and 1 are set, the six "
          "undefined bits are ignored", m, raw=bytes(raw))
    m = req(stream_id=10)
    valid("req-headers-trailing-bytes", "REQ_HEADERS with 3 bytes after the last header: "
          "ignored", m, raw=add_trailing(encode(m), b"\xaa\xbb\xcc"))

    # REQ_BODY
    valid("req-body", "First body frame, more to come", body())
    valid("req-body-last", "Last body frame", body(last=True, data="lang=en"))
    valid("req-body-last-truncated", "Last body frame, connector stopped at the body "
          "limit with more body left (both flags)", body(last=True, truncated=True))
    valid("req-body-empty-last", "Empty last body frame", body(last=True, data=""))
    valid("req-body-max", "Body frame of exactly 64 KiB, the largest allowed",
          body(stream_id=2, last=True, data=Rep("B", KIB64)))
    valid("req-body-binary", "Body bytes are opaque", body(data=Hex(bytes(range(256)))))
    m = body(last=True)
    raw = bytearray(encode(m))
    raw[5] = 0xFD
    valid("req-body-unknown-flags", "Flags 0xFD: bit 0 set, bit 1 clear, undefined bits "
          "ignored", m, raw=bytes(raw))

    # VERDICT
    valid("verdict-allow", "ALLOW: status and body limit are 0", verdict())
    valid("verdict-block", "BLOCK with status 403 and a reason",
          verdict(action=1, status=403, score=97, reason="ml.sqli"))
    valid("verdict-need-body", "NEED_BODY with a 64 KiB body limit",
          verdict(action=2, score=40, body_limit=65536))
    valid("verdict-deceive", "Action 3 DECEIVE (reserved); an MVP connector treats it "
          "as BLOCK with the status given", verdict(action=3, status=403, score=100,
                                                    reason="deception"))
    valid("verdict-unknown-action", "Action 200 is unknown; a connector treats it as "
          "BLOCK with the status given (spec 5.3)", verdict(action=200, status=451, score=0))
    valid("verdict-max-values", "Score 100, the highest BLOCK status 599, body limit "
          "0xFFFFFFFF, 65535-byte reason",
          verdict(stream_id=0xFFFFFFFFFFFFFFFF, action=1, status=599, score=100,
                  reason=Rep("r", 65535), body_limit=0xFFFFFFFF))
    for status in (200, 444, 65535):
        m = verdict(action=1, status=status, score=90, reason="ml.sqli")
        valid(f"verdict-block-status-{status}", f"BLOCK with status {status}, which a "
              "daemon must not send (C2 rule 17). It decodes; the connector answers 403. "
              "An encoder refuses it", m, encode_error="bad_block_status")
    m = verdict(action=1, status=403, score=99, reason="ml.xss")
    valid("verdict-trailing-bytes", "VERDICT with 8 bytes after the body limit: ignored",
          m, raw=add_trailing(encode(m), b"\x00" * 8))

    # ABORT, PING, PONG
    valid("abort", "ABORT on stream 12", {"type": "ABORT", "stream_id": 12})
    m = {"type": "ABORT", "stream_id": 12}
    valid("abort-trailing-bytes", "ABORT with a 2-byte payload: ignored", m,
          raw=add_trailing(encode(m), b"\x01\x02"))
    valid("ping", "PING on stream 0", {"type": "PING", "stream_id": 0,
                                       "data": Hex(bytes.fromhex("0102030405060708"))})
    valid("pong", "PONG on stream 0", {"type": "PONG", "stream_id": 0,
                                       "data": Hex(bytes.fromhex("0102030405060708"))})
    valid("ping-on-stream", "PING on a non-zero stream is allowed",
          {"type": "PING", "stream_id": 77, "data": Hex(b"\xff" * 8)})
    m = {"type": "PONG", "stream_id": 0, "data": Hex(bytes.fromhex("1122334455667788"))}
    valid("pong-trailing-bytes", "PONG with 4 bytes after the 8 echoed bytes: ignored",
          m, raw=add_trailing(encode(m), b"\x99" * 4))

    # ERROR
    valid("error-overloaded", "ERROR OVERLOADED (3) on a stream",
          {"type": "ERROR", "stream_id": 9, "code": 3, "message": "stream limit reached"})
    valid("error-protocol-connection", "ERROR PROTOCOL_ERROR (1) on stream 0: fatal for "
          "the connection",
          {"type": "ERROR", "stream_id": 0, "code": 1, "message": "malformed frame"})
    valid("error-unsupported-version", "ERROR UNSUPPORTED_VERSION (2) on stream 0",
          {"type": "ERROR", "stream_id": 0, "code": 2, "message": "version 2 not supported"})
    m = {"type": "ERROR", "stream_id": 0, "code": 2, "message": "no common version"}
    valid("error-trailing-bytes", "ERROR with 6 bytes after the message: ignored (ERROR "
          "only grows by appending, C2 rule 8)", m,
          raw=add_trailing(encode(m), b"\x00\x01\x02\x03\x04\x05"))
    valid("error-unknown-code", "ERROR with unknown code 999 and an empty message; "
          "treated as fatal for the stream",
          {"type": "ERROR", "stream_id": 5, "code": 999, "message": ""})

    # Extensions
    valid("extension-empty", "Extension type 0x80 with no payload",
          {"type": "EXTENSION", "stream_id": 0, "ext_type": 0x80, "flags": 0,
           "payload": ""})
    valid("extension-ff", "Extension type 0xFF on a stream, with flags and a payload; "
          "receivers that do not know it ignore it",
          {"type": "EXTENSION", "stream_id": 3, "ext_type": 0xFF, "flags": 0xA5,
           "payload": Hex(bytes.fromhex("deadbeef"))})

    # --- invalid ------------------------------------------------------------
    good_hello = encode(hello())
    invalid("truncated-header", "Only 10 of the 16 header bytes. In streaming mode: "
            "incomplete, 6 more bytes needed", good_hello[:10], "truncated")
    invalid("truncated-payload", "Valid header, payload cut short. In streaming mode: "
            "incomplete", good_hello[:-3], "truncated")
    invalid("empty", "No bytes at all. In streaming mode: incomplete, 16 bytes needed",
            b"", "truncated")
    invalid("payload-too-large", "Header declares 1 MiB + 1 bytes; rejected from the "
            "header alone", header(MIB + 1, REQ_HEADERS, 0, 1), "payload_too_large")
    invalid("payload-length-max-u32", "Header declares 0xFFFFFFFF bytes",
            header(0xFFFFFFFF, ABORT, 0, 1), "payload_too_large")
    invalid("reserved-not-zero", "Reserved header bytes 0x0001",
            header(0, ABORT, 0, 1, reserved=1), "reserved_not_zero")
    invalid("reserved-not-zero-high", "Reserved header bytes 0x8000",
            header(0, ABORT, 0, 1, reserved=0x8000), "reserved_not_zero")
    invalid("reserved-type-30", "Type 0x30 RESP_HEADERS is reserved in version 1",
            header(0, 0x30, 0, 1), "reserved_type")
    invalid("reserved-type-31", "Type 0x31 RESP_BODY is reserved in version 1",
            header(0, 0x31, 0, 1), "reserved_type")
    invalid("unknown-type-60", "Type 0x60 is neither defined nor an extension",
            header(0, 0x60, 0, 1), "unknown_type")
    invalid("unknown-type-00", "Type 0x00 is not defined", header(0, 0x00, 0, 0),
            "unknown_type")
    invalid("unknown-type-7e", "Type 0x7E, just below ERROR", header(0, 0x7E, 0, 0),
            "unknown_type")
    for ty, near in [(0x03, "HELLO_ACK"), (0x12, "REQ_BODY"), (0x21, "VERDICT"),
                     (0x32, "RESP_BODY"), (0x41, "ABORT"), (0x52, "PONG")]:
        invalid(f"unknown-type-{ty:02x}", f"Type 0x{ty:02X}, next to {near}, is not "
                "defined", header(0, ty, 0, 1), "unknown_type")

    # Several defects in one frame: the first check in the order of C2 rule 2
    # wins (length, reserved bytes, type, stream id, REQ_BODY length, payload).
    invalid("order-length-before-reserved", "Length 1 MiB + 1 and reserved bytes not "
            "zero", header(MIB + 1, ABORT, 0, 1, reserved=1), "payload_too_large")
    invalid("order-reserved-before-type", "Reserved bytes not zero and type 0x30",
            header(0, 0x30, 0, 1, reserved=1), "reserved_not_zero")
    invalid("order-type-before-stream", "Type 0x60 on stream 0: the type is "
            "rejected; stream rules exist only for defined types", header(0, 0x60, 0, 0), "unknown_type")
    invalid("order-stream-before-body-length", "REQ_BODY on stream 0 declaring 64 KiB "
            "+ 1 bytes", header(KIB64 + 1, REQ_BODY, 0, 0), "invalid_stream_id")
    v = encode(verdict(action=1, status=403, score=100))
    cut = 1 + 2 + 16 + 1  # action, status, id, score
    payload = bytearray(v[16:16 + cut])
    payload[-1] = 101
    invalid("order-score-before-short", "VERDICT with score 101, cut short right after "
            "the score: fields are checked in payload order",
            frame(VERDICT, bytes(payload), 1), "score_out_of_range")

    # Frames before an error are still delivered.
    first = verdict(action=1, status=403, score=97, reason="ml.sqli")
    invalid("frame-then-garbage", "A valid VERDICT, then a header with reserved bytes "
            "not zero: the VERDICT decodes, then the error",
            encode(first) + header(0, ABORT, 0, 1, reserved=7), "reserved_not_zero",
            frames=[first])
    ping = {"type": "PING", "stream_id": 0, "data": Hex(bytes(8))}
    invalid("frames-then-truncated", "A PING and a VERDICT, then 9 bytes of a header. "
            "In streaming mode: both frames, then incomplete",
            encode(ping) + encode(first) + encode(first)[:9], "truncated",
            frames=[ping, first])
    for name, ty, stream in [("hello", HELLO, 1), ("hello-ack", HELLO_ACK, 2),
                             ("req-headers", REQ_HEADERS, 0), ("req-body", REQ_BODY, 0),
                             ("verdict", VERDICT, 0), ("abort", ABORT, 0)]:
        need = "stream 0" if ty in (HELLO, HELLO_ACK) else "a non-zero stream"
        invalid(f"stream-id-{name}", f"{TYPE_NAMES[ty]} on stream {stream}; it needs {need}",
                header(0, ty, 0, stream), "invalid_stream_id")
    bad = bytearray(good_hello)
    bad[16:20] = b"SWAG"
    invalid("bad-magic", "HELLO magic SWAG instead of SWAF", bytes(bad), "bad_magic")
    invalid("hello-short", "HELLO payload of 3 bytes", frame(HELLO, b"SWA"), "short_payload")
    invalid("hello-ack-short", "HELLO_ACK without max streams",
            frame(HELLO_ACK, u16(1) + str16("0.1.0") + str16("web-01")), "short_payload")

    def req_payload(**kw):
        return encode(req(**kw))[16:]

    p = bytearray(req_payload())
    off = 2 + len("default")
    p[off] = 5
    invalid("bad-address-family", "Peer address family 5", frame(REQ_HEADERS, bytes(p), 1),
            "bad_address_family")
    p = bytearray(req_payload(peer=None))
    p[off + 1] = 1
    invalid("bad-address-family-client", "Client address family 1",
            frame(REQ_HEADERS, bytes(p), 1), "bad_address_family")
    invalid("address-short", "IPv6 peer address cut off by the payload end",
            frame(REQ_HEADERS, str16("default") + u8(6) + bytes(10), 1), "short_payload")
    p = bytearray(req_payload())
    p[0:2] = u16(500)
    invalid("str16-past-end", "Site length 500 runs past the payload end",
            frame(REQ_HEADERS, bytes(p), 1), "short_payload")
    p = bytearray(req_payload(headers=[]))
    t_off = off + 7 + 7 + 2 + 1 + 2 + len("GET")
    p[t_off:t_off + 4] = u32(0xFFFFFFF0)
    invalid("str32-past-end", "Request target length 0xFFFFFFF0 runs past the payload end",
            frame(REQ_HEADERS, bytes(p), 1), "short_payload")
    p = bytearray(req_payload(headers=[["a", "b"]]))
    p[-(2 + 1 + 4 + 1) - 2:-(2 + 1 + 4 + 1)] = u16(2)
    invalid("header-count-past-end", "Header count 2 with one header in the payload",
            frame(REQ_HEADERS, bytes(p), 1), "short_payload")
    p = req_payload(headers=[["a", "bcdef"]])
    invalid("header-value-past-end", "Last header value cut short by the payload end",
            frame(REQ_HEADERS, p[:-2], 1), "short_payload")
    p = bytearray(req_payload())
    p[off + 14 + 2] = 12
    invalid("http-version-12", "HTTP version 12", frame(REQ_HEADERS, bytes(p), 1),
            "bad_http_version")
    p = bytearray(req_payload())
    p[off + 14 + 2] = 0
    invalid("http-version-0", "HTTP version 0", frame(REQ_HEADERS, bytes(p), 1),
            "bad_http_version")
    p = bytearray(req_payload(headers=[]))
    cl_off = t_off + 4 + len("/search?q=shrike")
    p[cl_off:cl_off + 8] = i64(-2)
    invalid("content-length-minus-2", "Content length -2", frame(REQ_HEADERS, bytes(p), 1),
            "bad_content_length")
    p[cl_off:cl_off + 8] = i64(-(1 << 63))
    invalid("content-length-min", "Content length -2^63", frame(REQ_HEADERS, bytes(p), 1),
            "bad_content_length")
    invalid("body-too-large", "REQ_BODY of 64 KiB + 1 bytes",
            frame(REQ_BODY, b"B" * (KIB64 + 1), 1, 1), "body_too_large")
    invalid("body-too-large-header-only", "REQ_BODY header declaring 64 KiB + 1 bytes; "
            "rejected from the header alone", header(KIB64 + 1, REQ_BODY, 0, 1),
            "body_too_large")
    v = bytearray(encode(verdict(action=1, status=403, score=100)))
    v[16 + 1 + 2 + 16] = 101
    invalid("score-101", "VERDICT score 101", bytes(v), "score_out_of_range")
    v[16 + 1 + 2 + 16] = 255
    invalid("score-255", "VERDICT score 255", bytes(v), "score_out_of_range")
    invalid("verdict-short", "VERDICT without the body limit",
            encode_cut(verdict(), 4), "short_payload")
    invalid("ping-short", "PING with 7 bytes", frame(PING, bytes(7)), "short_payload")
    invalid("pong-empty", "PONG with no payload", frame(PONG, b""), "short_payload")
    invalid("error-short", "ERROR with a message length past the payload end",
            frame(ERROR, u16(3) + u16(10) + b"abc", 1), "short_payload")


def add_trailing(data, extra):
    """Appends bytes to a frame's payload and fixes the length field."""
    payload = data[16:] + extra
    return u32(len(payload)) + data[4:16] + payload


def encode_cut(m, n):
    """Encodes a frame and drops the last n payload bytes."""
    data = encode(m)
    payload = data[16:-n]
    return u32(len(payload)) + data[4:16] + payload


def write(cases, base, sub):
    d = base / sub
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.json"):
        f.unlink()
    names = set()
    for c in cases:
        assert c["name"] not in names, c["name"]
        names.add(c["name"])
        (d / f"{c['name']}.json").write_text(json.dumps(c, indent=2) + "\n")


if __name__ == "__main__":
    build()
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    write(VALID, out, "valid")
    write(INVALID, out, "invalid")
    print(f"{len(VALID)} valid, {len(INVALID)} invalid")
