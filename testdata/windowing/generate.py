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

# Keep in step with PREFILTER_VERSION in crates/shrike-core. Raising it means
# every model bundle must be retrained (spec 9.3, C6).
PREFILTER_VERSION = 1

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


def case(name, description, kind, value, cleared, total, windows=()):
    """One field: whether the prefilter clears it, its window count before
    selection, and the ranges of the windows the model scores (none when the
    value is cleared)."""
    data = b(value)
    windows = list(windows)
    assert not (cleared and windows), name
    tokens = []
    for start, end in windows:
        chunk = data[start:end]
        assert 1 <= len(chunk) <= 256 and len(chunk) == end - start, (name, start, end)
        seq = [LOCATION_CLASS_BASE + KIND_IDS[kind]] + list(chunk)
        tokens.append(seq + [PADDING] * (SEQUENCE - len(seq)))
    CASES.append({
        "name": name,
        "description": description,
        "prefilter_version": PREFILTER_VERSION,
        "kind": kind,
        "value": j(value),
        "length": len(data),
        "cleared": cleared,
        "window_count": total,
        "windows": [list(w) for w in windows],
        "tokens": tokens,
    })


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
    for key in ("name", "description", "prefilter_version", "kind", "value",
                "length", "cleared", "window_count", "windows"):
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
