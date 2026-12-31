#!/usr/bin/env python3
"""Writes the prefilter and windowing golden vectors in testdata/windowing/vectors.

Each case below is a field (kind and decoded value) with what the prefilter
and the windowing must give for it, written out by hand from contract C6
(dev-docs/contracts/model-bundle.md): whether the prefilter clears
it, how many windows the value has, and the byte range of each window the
model scores. Only the token sequences are built mechanically from those
ranges (class token, bytes, padding). The format of the files is described
in README.md next to this script.

Usage: python3 testdata/windowing/generate.py [output directory]
(standard library only)

The generator removes and rewrites every *.json file in vectors/ under the
output directory, by default the directory of this script. Change a case
here, never in the JSON files: CI regenerates them and fails if they differ
(scripts/check golden).
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent

# The prefilter versions of crates/shrike-core (`Prefilter::ALL`). Each case
# is written for one version; a bundle records the version it was trained
# with and the engine applies that one (spec 9.3, C6).
PREFILTER_VERSIONS = (1, 2)

# C6 "Tokens": class = location kind id (C5), token 256 + class.
KIND_IDS = {
    "path": 0, "query": 1, "query_name": 2, "header": 3, "cookie": 4,
    "form": 5, "form_name": 6, "json": 7, "json_name": 8, "multipart": 9,
    "body_raw": 10, "cookie_name": 11, "multipart_name": 12,
    "multipart_filename": 13,
}
LOCATION_CLASS_BASE = 256
PADDING = 272
SEQUENCE = 257

# Bundle format 2 (dev-docs/ml/field-aware-input.md; in C6 only if arm N1
# passes): class token, a 32-position name slot (padding on the left, the
# name bytes right-aligned), the separator, then the value as in format 1.
NAME_SLOT = 32
SEPARATOR = 273
SEQUENCE_V2 = 1 + NAME_SLOT + 1 + 256

# A 13-byte pattern: 13 and the stride 192 share no factor, so a window cut
# at a wrong offset has different bytes.
PATTERN = "<script>x=1;/"


class Rep:
    """A byte string made of `text` repeated `count` times."""

    def __init__(self, text, count):
        self.text, self.count = text, count


def b(v):
    """The bytes of a value: str (UTF-8), bytes, Rep, or a list of those."""
    if isinstance(v, list):
        return b"".join(b(part) for part in v)
    if isinstance(v, str):
        return v.encode()
    if isinstance(v, Rep):
        return v.text.encode() * v.count
    return v


def j(v):
    """The JSON form of a byte value (README.md, "Bytes")."""
    if isinstance(v, list):
        return [j(part) for part in v]
    if isinstance(v, Rep):
        return {"repeat": v.text, "count": v.count}
    data = b(v)
    try:
        return data.decode()
    except UnicodeDecodeError:
        return {"hex": data.hex()}


def full(start):
    """A full window starting at `start`."""
    return (start, start + 256)


CASES = []


def case(name, description, kind, value, cleared, total, windows=(), version=1, field_name=None, slot=None):
    """One field: whether prefilter `version` clears it, its window count
    before selection, and the ranges of the windows the model scores (none
    when the value is cleared). With `field_name`, a format-2 case: the
    field's C5 name and the name slot's bytes (`slot`, written by hand)."""
    assert version in PREFILTER_VERSIONS, name
    data = b(value)
    windows = list(windows)
    assert not (cleared and windows), name
    tokens = []
    for start, end in windows:
        chunk = data[start:end]
        assert 1 <= len(chunk) <= 256 and len(chunk) == end - start, (name, start, end)
        if field_name is None:
            seq = [LOCATION_CLASS_BASE + KIND_IDS[kind]] + list(chunk)
            tokens.append(seq + [PADDING] * (SEQUENCE - len(seq)))
        else:
            slot_bytes = b(slot)
            assert len(slot_bytes) <= NAME_SLOT, name
            seq = ([LOCATION_CLASS_BASE + KIND_IDS[kind]]
                   + [PADDING] * (NAME_SLOT - len(slot_bytes)) + list(slot_bytes)
                   + [SEPARATOR] + list(chunk))
            tokens.append(seq + [PADDING] * (SEQUENCE_V2 - len(seq)))
    c = {
        "name": name,
        "description": description,
        "prefilter_version": version,
        "kind": kind,
    }
    if field_name is not None:
        c.update({"format": 2, "field_name": j(field_name), "name_slot": j(slot)})
    c.update({
        "value": j(value),
        "length": len(data),
        "cleared": cleared,
        "window_count": total,
        "windows": [list(w) for w in windows],
        "tokens": tokens,
    })
    CASES.append(c)


# --- Prefilter (C6 "Prefilter version") ---------------------------------

case("prefilter-empty", "an empty value is always cleared",
     "query", "", True, 0)
case("prefilter-one-letter", "a single letter is cleared",
     "query", "a", True, 1)
case("prefilter-byte-set", "every byte of the set: letters, digits, _ - . , @ :",
     "query", "ABCXYZabcxyz0123456789_-.,@:", True, 1)
case("prefilter-email", "a typical e-mail address is cleared",
     "form", "alice.smith@example.com", True, 1)
case("prefilter-single-dots", "dots that are never adjacent are cleared",
     "path", ".a.b.", True, 1)
case("prefilter-256-plain", "256 plain bytes are cleared (at most 256)",
     "cookie", Rep("a", 256), True, 1)
case("prefilter-dot-dot", "two adjacent dots are scored",
     "query", "a..b", False, 1, [(0, 4)])
case("prefilter-only-dot-dot", "the value .. alone is scored",
     "query", "..", False, 1, [(0, 2)])
case("prefilter-space", "whitespace is always scored",
     "header", "two words", False, 1, [(0, 9)])
case("prefilter-tab", "a tab is scored",
     "header", "a\tb", False, 1, [(0, 3)])
case("prefilter-slash", "a slash is not in the set",
     "path", "/login", False, 1, [(0, 6)])
case("prefilter-quote", "one byte outside the set is scored",
     "query", "'", False, 1, [(0, 1)])
case("prefilter-nul", "a NUL byte is scored",
     "json", b"a\x00", False, 1, [(0, 2)])
case("prefilter-high-byte", "a byte at or above 0x80 is never in the set",
     "query", b"caf\xc3\xa9", False, 1, [(0, 5)])
case("prefilter-invalid-utf8", "non-UTF-8 bytes are scored and windowed as bytes",
     "body_raw", b"\xff\xfe", False, 1, [(0, 2)])
case("prefilter-256-ends-dot-dot", "256 plain bytes ending in .. are scored",
     "cookie", [Rep("a", 254), ".."], False, 1, [full(0)])
case("prefilter-256-ends-semicolon", "256 bytes whose last byte is outside the set are scored",
     "cookie", [Rep("a", 255), ";"], False, 1, [full(0)])
for byte, label in [(0x2F, "slash"), (0x3B, "semicolon"), (0x3F, "question"),
                    (0x5B, "bracket"), (0x60, "backtick"), (0x7B, "brace"),
                    (0x2B, "plus"), (0x5E, "caret"), (0x7F, "del")]:
    case(f"prefilter-outside-{label}",
         f"byte {byte:#04x}, next to the set in ASCII, is scored",
         "query", bytes([0x61, byte]), False, 1, [(0, 2)])
case("prefilter-257-plain", "257 plain bytes are too long to clear",
     "cookie", Rep("a", 257), False, 2, [full(0), (192, 257)])

# --- Prefilter version 2: plain paths (C6 "Prefilter version", #114) -----
# Every case above is written for version 1; version 2 gives the same for
# every kind but path (the tests check it). These cases are version 2.


def v2(name, description, kind, value, cleared, total, windows=()):
    case("prefilter2-" + name, description, kind, value, cleared, total, windows, version=2)


def scored_path(name, description, value):
    n = len(b(value))
    assert n <= 256, name
    v2(name, description, "path", value, False, 1, [(0, n)])


v2("root", "the path / is plain", "path", "/", True, 1)
v2("login", "/login is plain in version 2 (version 1 scores it: prefilter-slash)",
   "path", "/login", True, 1)
v2("segments", "plain segments with every byte of the segment set",
   "path", "/ocs/v2.php/cloud/ABCXYZabcxyz0123456789_-.,@", True, 1)
v2("trailing-slash", "a trailing slash is allowed", "path", "/apps/activity/", True, 1)
v2("single-dots", "dots inside a segment, never at its ends, never adjacent",
   "path", "/a.b.c/v1.2.3", True, 1)
v2("no-slash", "a plain value without a slash: cleared by the value rule, as in version 1",
   "path", "v1.2.3", True, 1)
v2("256", "a plain path of 256 bytes is cleared", "path", ["/", Rep("a", 255)], True, 1)
v2("257", "a plain path of 257 bytes is scored", "path", ["/", Rep("a", 256)], False, 2,
   [full(0), (192, 257)])
v2("query-shape", "only the path is split into segments: a query value with slashes is scored",
   "query", "/ocs/v2.php", False, 1, [(0, 11)])
scored_path("dot-dot", "a .. segment is scored", "/a/../etc/passwd")
scored_path("dot-segment", "a . segment is scored", "/a/./b")
scored_path("dot-dot-inside", "a segment containing .. is scored", "/a..b/c")
scored_path("hidden", "a segment starting with a dot is scored", "/.env")
scored_path("trailing-dot", "a segment ending with a dot is scored", "/index.php.")
scored_path("empty-segment", "an empty segment (double slash) is scored", "//etc/passwd")
scored_path("colon", "a colon is not in the segment set", "/c:/windows/win.ini")
scored_path("percent", "an escape left after decoding is scored", "/a/%2e%2e/b")
scored_path("overlong", "overlong UTF-8 (C0 AE) is scored", b"/a/\xc0\xae/b")
scored_path("nul", "a NUL byte is scored", b"/index.php\x00.jpg")
scored_path("backslash", "a backslash is scored", "/a\\..\\b")
scored_path("semicolon", "a metacharacter is scored", "/x;id")
scored_path("at-at", "@@ (an SQL server variable) is scored", "/products/@@version")
v2("single-at", "one @ per run, as in an e-mail address, is plain", "path", "/files/a@example.com/b@c", True, 1)
scored_path("space", "whitespace is scored", "/a b")
scored_path("absolute-form", "an absolute-form target is scored", "http://h.example/a")
scored_path("asterisk", "an asterisk-form target is scored", "*")

# --- Location class tokens: one case per kind (C6 "Tokens") -------------

for kind in KIND_IDS:
    case(f"kind-{kind.replace('_', '-')}",
         f"the class token of {kind} is {LOCATION_CLASS_BASE + KIND_IDS[kind]}",
         kind, "<x>", False, 1, [(0, 3)])

case("bytes-all-values", "every byte value 0 to 255, in order: tokens 0 to 255",
     "body_raw", bytes(range(256)), False, 1, [full(0)])

# --- Windowing at edge lengths (C6 "Windowing") --------------------------


def cut(length):
    """PATTERN repeated and cut to exactly `length` bytes: whole repeats,
    then the start of PATTERN."""
    whole, rest = divmod(length, len(PATTERN))
    return [Rep(PATTERN, whole), PATTERN[:rest]]


case("len-1", "one byte: one window of 1 byte",
     "query", cut(1), False, 1, [(0, 1)])
case("len-255", "255 bytes: one short window",
     "query", cut(255), False, 1, [(0, 255)])
case("len-256", "256 bytes: exactly one full window",
     "query", cut(256), False, 1, [full(0)])
case("len-257", "257 bytes: a second window of 65 bytes at 192",
     "query", cut(257), False, 2, [full(0), (192, 257)])
case("len-448", "448 bytes: two full windows",
     "json", cut(448), False, 2, [full(0), full(192)])
case("len-449", "449 bytes: a third window of 65 bytes at 384",
     "json", cut(449), False, 3, [full(0), full(192), (384, 449)])
case("len-640", "640 bytes: three full windows",
     "form", cut(640), False, 3, [full(0), full(192), full(384)])
case("len-641", "641 bytes: four windows",
     "form", cut(641), False, 4, [full(0), full(192), full(384), (576, 641)])
case("len-1600", "1600 bytes: exactly 8 windows, all used",
     "body_raw", cut(1600), False, 8,
     [full(0), full(192), full(384), full(576),
      full(768), full(960), full(1152), full(1344)])
case("len-1601", "1601 bytes: 9 windows, the first 4 and the last 4 used",
     "body_raw", cut(1601), False, 9,
     [full(0), full(192), full(384), full(576),
      full(960), full(1152), full(1344), (1536, 1601)])
case("len-1792", "1792 bytes: 9 windows, the last one full",
     "multipart", cut(1792), False, 9,
     [full(0), full(192), full(384), full(576),
      full(960), full(1152), full(1344), full(1536)])
case("len-65536", "64 KiB: 341 windows, the middle 333 not scored",
     "body_raw", cut(65536), False, 341,
     [full(0), full(192), full(384), full(576),
      full(64704), full(64896), full(65088), (65280, 65536)])
case("len-65537", "64 KiB + 1: 342 windows, the last one of 65 bytes",
     "header", cut(65537), False, 342,
     [full(0), full(192), full(384), full(576),
      full(64896), full(65088), full(65280), (65472, 65537)])


# --- Format 2: the name slot (field-aware-input.md, "The name bytes") -----


def f2(name, description, kind, field_name, slot, value="<x>", total=1, windows=((0, 3),), cleared=False):
    case("format2-" + name, description, kind, value, cleared, total, windows,
         field_name=field_name, slot=slot)


f2("query", "a query value carries its parameter name as it is", "query", "id", "id")
f2("form", "a form value carries its name", "form", "comment", "comment")
f2("cookie", "a cookie value carries its name, case kept", "cookie", "SessionID", "SessionID")
f2("multipart", "a multipart value carries the part's name", "multipart", "upload", "upload")
f2("multipart-filename", "a filename carries the part's name", "multipart_filename", "avatar", "avatar")
f2("json-path", "a JSON value carries its full path, an array index and a dotted key included",
   "json", 'a.b[0]["c.d"]', 'a.b[0]["c.d"]')
f2("json-long", "a JSON path over 32 bytes keeps its last 32 bytes",
   "json", "order.customer.addresses[0].street.line1", "stomer.addresses[0].street.line1")
f2("header", "a header name is ASCII-lowercased", "header", "X-Forwarded-For", "x-forwarded-for")
f2("header-long", "a header name over 32 bytes: lowercased, then its last 32 bytes",
   "header", "X-Very-Long-Custom-Header-Name-ABCDEFGH", "long-custom-header-name-abcdefgh")
f2("header-non-ascii", "only A to Z change in a header name; other bytes stay",
   "header", b"X-\xc3\x89t\xff", b"x-\xc3\x89t\xff")
f2("query-32", "a name of exactly 32 bytes fills the slot",
   "query", Rep("Ab", 16), Rep("Ab", 16))
f2("query-33", "a name of 33 bytes loses its first byte", "query", ["Z", Rep("Ab", 16)], Rep("Ab", 16))
f2("query-non-utf8", "name bytes need not be UTF-8", "query", b"n\xff\xfe", b"n\xff\xfe")
f2("query-empty-name", "an empty name gives an all-padding slot", "query", "", "")
f2("path", "the path has no name: an empty slot", "path", "", "", value="/a<x>", windows=((0, 5),))
f2("body-raw", "body_raw has no name: an empty slot", "body_raw", "", "")
for k in ("query_name", "form_name", "cookie_name", "json_name", "multipart_name"):
    f2(k.replace("_", "-"), f"a {k} field's value is the name: an empty slot, whatever its C5 name",
       k, "cmd", "", value="cmd;id", windows=((0, 6),))
f2("long-value", "every window of a long value carries the same slot",
   "form", "msg", "msg", value=cut(1601), total=9,
   windows=[full(0), full(192), full(384), full(576),
            full(960), full(1152), full(1344), (1536, 1601)])
f2("cleared", "a cleared value has no windows, with or without a name",
   "query", "q", "q", value="plain", total=1, windows=(), cleared=True)


def self_check(c):
    """The hand-written ranges agree with the C6 formula (catches typos)."""
    n = c["length"]
    total = 0 if n == 0 else 1 if n <= 256 else 1 + -(-(n - 256) // 192)
    assert c["window_count"] == total, c["name"]
    if c["cleared"]:
        assert c["windows"] == [], c["name"]
        return
    idx = list(range(total)) if total <= 8 else [0, 1, 2, 3] + list(range(total - 4, total))
    want = [[192 * i, min(192 * i + 256, n)] for i in idx]
    assert c["windows"] == want, (c["name"], c["windows"], want)


def dump(c):
    """The case as JSON: one key per line, one token sequence per line."""
    lines = ["{"]
    for key in ("name", "description", "prefilter_version", "kind", "format",
                "field_name", "name_slot", "value", "length", "cleared",
                "window_count", "windows"):
        if key in c:
            lines.append(f" {json.dumps(key)}: {json.dumps(c[key])},")
    seqs = ",\n".join("  " + json.dumps(t, separators=(",", ":")) for t in c["tokens"])
    lines.append(' "tokens": [' + ("\n" + seqs + "\n ]" if seqs else "]"))
    lines.append("}")
    text = "\n".join(lines) + "\n"
    assert json.loads(text) == c
    return text


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    vectors = out / "vectors"
    vectors.mkdir(parents=True, exist_ok=True)
    for old in vectors.glob("*.json"):
        old.unlink()
    names = set()
    for c in CASES:
        assert c["name"] not in names, c["name"]
        names.add(c["name"])
        self_check(c)
        (vectors / (c["name"] + ".json")).write_text(dump(c), encoding="utf-8")
    print(f"wrote {len(CASES)} vectors to {vectors}")


if __name__ == "__main__":
    main()
