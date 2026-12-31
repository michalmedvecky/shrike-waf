"""The Python bindings give exactly the golden prefilter and windowing vectors.

crates/shrike-core/tests/windowing.rs checks the Rust functions against the
same files, so passing both means the training pipeline and the ML engine
build the same model inputs from every vector (spec 9.1, 10.1, contract C6).
The file format is in testdata/windowing/README.md.

Run with `scripts/check python`, which builds the module and puts it on the
path. Standard library only.
"""

import json
import pathlib
import unittest

import shrike_core

ROOT = pathlib.Path(__file__).resolve().parents[3]
VECTORS = ROOT / "testdata" / "windowing" / "vectors"


def value(v):
    """A byte value (README.md, "Bytes")."""
    if isinstance(v, str):
        return v.encode()
    if isinstance(v, list):
        return b"".join(value(part) for part in v)
    if "hex" in v:
        return bytes.fromhex(v["hex"])
    return v["repeat"].encode() * v["count"]


def cases():
    files = sorted(VECTORS.glob("*.json"))
    assert len(files) >= 40, f"vectors missing in {VECTORS}"
    for path in files:
        case = json.loads(path.read_text(encoding="utf-8"))
        assert case["name"] == path.stem
        yield case


class GoldenVectors(unittest.TestCase):
    def test_vectors(self):
        for case in cases():
            if case.get("format", 1) != 1:
                continue  # format 2: until the bindings take a name (field-aware-input.md)
            with self.subTest(case["name"]):
                version = case["prefilter_version"]
                self.assertIn(version, shrike_core.PREFILTER_VERSIONS)
                kind = case["kind"]
                v = value(case["value"])
                self.assertEqual(len(v), case["length"])
                self.assertIs(shrike_core.prefilter_clears(kind, v, version), case["cleared"])
                self.assertEqual(shrike_core.tokens(kind, v, version), case["tokens"])
                if version == 1 and kind != "path":
                    # Every later version handles kinds other than path as version 1.
                    for other in shrike_core.PREFILTER_VERSIONS:
                        self.assertIs(shrike_core.prefilter_clears(kind, v, other), case["cleared"])
                        self.assertEqual(shrike_core.tokens(kind, v, prefilter_version=other), case["tokens"])
                if not case["cleared"]:
                    want = [[shrike_core.LOCATION_CLASS_BASE
                             + shrike_core.LOCATION_KINDS.index(case["kind"])]
                            + list(v[s:e]) for s, e in case["windows"]]
                    want = [t + [shrike_core.PADDING_TOKEN] * (257 - len(t)) for t in want]
                    self.assertEqual(shrike_core.tokens(kind, v, version), want)


class Interface(unittest.TestCase):
    def test_constants(self):
        # C6 "Tokens", "Windowing" and "Prefilter version"; the manifest's
        # `window` and `tokens` objects carry the same numbers.
        self.assertEqual(shrike_core.PREFILTER_VERSION, 2)
        self.assertEqual(shrike_core.PREFILTER_VERSIONS, (1, 2))
        self.assertEqual(shrike_core.WINDOW_BYTES, 256)
        self.assertEqual(shrike_core.WINDOW_STRIDE, 192)
        self.assertEqual(shrike_core.MAX_WINDOWS_PER_FIELD, 8)
        self.assertEqual(shrike_core.WINDOW_HEAD, 4)
        self.assertEqual(shrike_core.WINDOW_TAIL, 4)
        self.assertEqual(shrike_core.SEQUENCE_LENGTH, 257)
        self.assertEqual(shrike_core.VOCABULARY_SIZE, 273)
        self.assertEqual(shrike_core.LOCATION_CLASS_BASE, 256)
        self.assertEqual(shrike_core.LOCATION_CLASS_COUNT, 16)
        self.assertEqual(shrike_core.PADDING_TOKEN, 272)

    def test_class_token_is_kind_id(self):
        for i, kind in enumerate(shrike_core.LOCATION_KINDS):
            (seq,) = shrike_core.tokens(kind, b"<x>")
            self.assertEqual(seq[0], shrike_core.LOCATION_CLASS_BASE + i)
            self.assertEqual(len(seq), shrike_core.SEQUENCE_LENGTH)

    def test_cleared_value_has_no_tokens(self):
        self.assertEqual(shrike_core.tokens("query", b"alice"), [])
        self.assertEqual(shrike_core.tokens("query", b""), [])

    def test_every_single_byte(self):
        # An expression independent of the Rust byte set (C6 "Prefilter
        # version"): ASCII letters, digits and _ - . , @ :
        for b in range(256):
            c = chr(b)
            want = c.isascii() and (c.isalnum() or c in "_-.,@:")
            with self.subTest(byte=b):
                for version in shrike_core.PREFILTER_VERSIONS:
                    self.assertIs(shrike_core.prefilter_clears("query", bytes([b]), version), want)
                self.assertEqual(len(shrike_core.tokens("query", bytes([b]))), 0 if want else 1)

    def test_default_is_the_newest_version(self):
        # Version 2 clears a plain path, version 1 scores it (C6, #114).
        path = b"/ocs/v2.php/cloud/user"
        self.assertTrue(shrike_core.prefilter_clears("path", path))
        self.assertEqual(shrike_core.tokens("path", path), [])
        self.assertFalse(shrike_core.prefilter_clears("path", path, 1))
        self.assertEqual(len(shrike_core.tokens("path", path, prefilter_version=1)), 1)
        self.assertFalse(shrike_core.prefilter_clears("path", b"/a/../b"))

    def test_long_value_uses_head_and_tail(self):
        v = bytes(i % 251 for i in range(100_000))
        n = 1 + (len(v) - 256 + 191) // 192
        seqs = shrike_core.tokens("body_raw", v)
        self.assertEqual(len(seqs), 8)
        starts = [192 * i for i in list(range(4)) + list(range(n - 4, n))]
        pad = shrike_core.PADDING_TOKEN
        want = [list(v[i:i + 256]) for i in starts]
        self.assertEqual([s[1:] for s in seqs], [w + [pad] * (256 - len(w)) for w in want])

    def test_errors(self):
        with self.assertRaises(ValueError):
            shrike_core.tokens("nope", b"'")
        with self.assertRaises(TypeError):
            shrike_core.prefilter_clears("query", "text")
        with self.assertRaises(TypeError):
            shrike_core.prefilter_clears(b"no kind")
        with self.assertRaises(ValueError):
            shrike_core.prefilter_clears("nope", b"a")
        for bad in (0, 3):
            with self.assertRaises(ValueError):
                shrike_core.prefilter_clears("query", b"a", bad)
            with self.assertRaises(ValueError):
                shrike_core.tokens("query", b"'", prefilter_version=bad)
        with self.assertRaises(TypeError):
            shrike_core.tokens("query", "text")


if __name__ == "__main__":
    unittest.main()
