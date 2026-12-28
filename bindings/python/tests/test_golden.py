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


def args(case):
    r = case["request"]
    return (
        value(r["method"]),
        value(r["target"]),
        [(value(n), value(v)) for n, v in r["headers"]],
        value(r["body"]),
        r["body_state"],
    )


def run(case):
    return shrike_core.normalise(*args(case))


def span_tuple(span):
    """A vector's `span` key as `spans()` returns it."""
    value_range = span.get("value", [None, None])
    return (span["source"], span.get("header"), span["raw"][0], span["raw"][1], value_range[0], value_range[1])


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

    def test_spans(self):
        """spans() gives every field's C5 raw span (the vectors' `span` key),
        and each raw range holds exactly the field's raw bytes (except the
        overflow `body_raw` field of a request over the field limit, whose
        span runs from where it starts to the end of its source)."""
        for case in cases():
            with self.subTest(case["name"]):
                method, target, headers, body, state = args(case)
                got = shrike_core.spans(method, target, headers, body, state)
                self.assertEqual(got, [span_tuple(f["span"]) for f in case["fields"]])
                fields, _ = run(case)
                self.assertEqual(len(got), len(fields))
                for (source, header, start, end, _vs, _ve), (kind, _name, raw, _decoded) in zip(got, fields):
                    if kind == "body_raw" and source != "body":
                        continue  # the overflow field (C5 "Limits")
                    text = {"target": target, "body": body}.get(source)
                    if source == "header":
                        text = headers[header][1]
                    self.assertEqual(text[start:end], raw)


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

    def test_spans_interface(self):
        self.assertEqual(
            shrike_core.spans(b"GET", b"/a?b=%27", [(b"X-A", b"v")]),
            [("target", None, 0, 2, None, None), ("target", None, 3, 4, None, None),
             ("target", None, 5, 8, None, None), ("header", 0, 0, 1, None, None)],
        )
        # The body is ignored while body_state is "none", as in normalise.
        self.assertEqual(len(shrike_core.spans(b"POST", b"/", [], b"x")), 1)
        with self.assertRaisesRegex(ValueError, "unknown body_state"):
            shrike_core.spans(b"GET", b"/", [], b"", "half")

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
