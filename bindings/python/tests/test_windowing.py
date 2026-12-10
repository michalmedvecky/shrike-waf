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
            with self.subTest(case["name"]):
                self.assertEqual(case["prefilter_version"], shrike_core.PREFILTER_VERSION)
                v = value(case["value"])
                self.assertEqual(len(v), case["length"])
                self.assertIs(shrike_core.prefilter_clears(v), case["cleared"])
                self.assertEqual(shrike_core.tokens(case["kind"], v), case["tokens"])
                got = shrike_core.windows(v)
                self.assertEqual(len(got), min(case["window_count"], 8))
                if not case["cleared"]:
                    self.assertEqual(got, [v[s:e] for s, e in case["windows"]])


class Interface(unittest.TestCase):
    def test_constants(self):
        # C6 "Tokens", "Windowing" and "Prefilter version"; the manifest's
        # `window` and `tokens` objects carry the same numbers.
        self.assertEqual(shrike_core.PREFILTER_VERSION, 1)
        self.assertEqual(shrike_core.PREFILTER_MAX_BYTES, 256)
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
        self.assertEqual(shrike_core.windows(b""), [])
        # windows() does not apply the prefilter.
        self.assertEqual(shrike_core.windows(b"alice"), [b"alice"])

    def test_long_value_uses_head_and_tail(self):
        v = bytes(i % 251 for i in range(100_000))
        n = 1 + (len(v) - 256 + 191) // 192
        ws = shrike_core.windows(v)
        self.assertEqual(len(ws), 8)
        self.assertEqual(ws[:4], [v[192 * i:192 * i + 256] for i in range(4)])
        self.assertEqual(ws[4:], [v[192 * i:192 * i + 256] for i in range(n - 4, n)])

    def test_errors(self):
        with self.assertRaises(ValueError):
            shrike_core.tokens("nope", b"'")
        with self.assertRaises(TypeError):
            shrike_core.prefilter_clears("text")
        with self.assertRaises(TypeError):
            shrike_core.windows("text")


if __name__ == "__main__":
    unittest.main()
