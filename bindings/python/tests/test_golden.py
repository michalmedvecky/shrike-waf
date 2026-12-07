"""The Python bindings return exactly the golden normaliser vectors.

crates/shrike-core/tests/normaliser.rs checks the Rust normaliser against the
same files, so passing both means the bindings and the Rust API give the same
output on every vector (spec 14.1 W3, contract C5). The file format is in
testdata/normaliser/README.md.

Run with `scripts/check python`, which builds the module and puts it on the
path. Standard library only.
"""

import json
import pathlib
import unittest

import shrike_core

ROOT = pathlib.Path(__file__).resolve().parents[3]
VECTORS = ROOT / "testdata" / "normaliser" / "vectors"


def value(v):
    """A byte value: a text string, {"hex": ...} or {"repeat": ..., "count": n}."""
    if isinstance(v, str):
        return v.encode()
    if "hex" in v:
        return bytes.fromhex(v["hex"])
    return v["repeat"].encode() * v["count"]


def cases():
    files = sorted(VECTORS.glob("*.json"))
    assert len(files) >= 50, f"vectors missing in {VECTORS}"
    for path in files:
        case = json.loads(path.read_text(encoding="utf-8"))
        assert case["name"] == path.stem
        yield case


def run(case):
    r = case["request"]
    return shrike_core.normalise(
        value(r["method"]),
        value(r["target"]),
        [(value(n), value(v)) for n, v in r["headers"]],
        value(r["body"]),
        r["body_state"],
    )


class GoldenVectors(unittest.TestCase):
    def test_vectors(self):
        for case in cases():
            with self.subTest(case["name"]):
                self.assertEqual(case["normaliser_version"], shrike_core.NORMALISER_VERSION)
                fields, partial = run(case)
                want = [
                    (f["kind"], value(f["name"]), value(f["raw"]), value(f["decoded"]))
                    for f in case["fields"]
                ]
                self.assertEqual(fields, want)
                self.assertIs(partial, case["partial_parse"])
                for f in case["fields"]:
                    self.assertEqual(shrike_core.LOCATION_KINDS[f["kind_id"]], f["kind"])
                for kind, _name, raw, decoded in fields:
                    self.assertEqual(shrike_core.decode(kind, raw), decoded)


class Interface(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(
            shrike_core.LOCATION_KINDS,
            ("path", "query", "query_name", "header", "cookie", "form",
             "form_name", "json", "json_name", "multipart", "body_raw",
             "cookie_name", "multipart_name", "multipart_filename"),
        )
        self.assertEqual(shrike_core.MAX_FIELDS, 512)
        self.assertEqual(shrike_core.MAX_JSON_DEPTH, 32)
        self.assertIsInstance(shrike_core.NORMALISER_VERSION, int)

    def test_defaults(self):
        fields, partial = shrike_core.normalise(b"GET", b"/a?b=%27", [])
        self.assertEqual(
            fields,
            [("path", b"", b"/a", b"/a"), ("query_name", b"b", b"b", b"b"),
             ("query", b"b", b"%27", b"'")],
        )
        self.assertFalse(partial)
        # The body is ignored while body_state is "none".
        fields, _ = shrike_core.normalise(b"POST", b"/", [], b"x")
        self.assertEqual(len(fields), 1)

    def test_errors(self):
        with self.assertRaises(ValueError):
            shrike_core.decode("nope", b"x")
        with self.assertRaises(ValueError):
            shrike_core.normalise(b"GET", b"/", [], b"", "partial")
        with self.assertRaises(TypeError):
            shrike_core.normalise("GET", "/", [])


if __name__ == "__main__":
    unittest.main()
