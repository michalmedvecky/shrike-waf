"""The Python bundle checker agrees with the Rust loader on every fixture (contract C6, CI checks a and b).

testdata/model-bundle/ holds a valid bundle and one invalid bundle per
failing load check, with the error code each must fail with (cases.json);
crates/engine-ml/tests/bundle.rs loads the same files. The golden cases
and the ONNX Runtime session checks need onnxruntime (installed in the CI
pipeline job from testdata/model-bundle/requirements.lock).
"""

import importlib.util
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import bundlecheck  # noqa: E402

FIXTURES = REPO / "testdata" / "model-bundle"
CASES = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))
HAVE_ORT = importlib.util.find_spec("onnxruntime") is not None and importlib.util.find_spec("numpy") is not None


def _needs_runtime(code, data):
    """Whether only ONNX Runtime (session check 14b or golden check 16) can find what is wrong."""
    if code == "bundle.golden":
        return True
    if code != "bundle.model":
        return False
    try:
        bundlecheck.check_model_proto(bundlecheck.read_tar(data)["model.onnx"])
    except bundlecheck.BundleError:
        return False
    return True


class Fixtures(unittest.TestCase):
    def test_valid_bundle_passes(self):
        data = (FIXTURES / "valid" / "tiny.swm").read_bytes()
        m = bundlecheck.check_bundle(data, golden=HAVE_ORT)
        self.assertEqual(m["name"], "fixture")

    def test_prefilter_2_bundle_passes(self):
        # Its golden check runs with the bundle's prefilter version 2; the
        # same vectors fail with version 1 (invalid/golden-prefilter-1-path).
        data = (FIXTURES / "valid" / "prefilter-2.swm").read_bytes()
        m = bundlecheck.check_bundle(data, golden=HAVE_ORT)
        self.assertEqual(m["prefilter_version"], 2)

    def test_format_2_bundle_passes(self):
        # Bundle format 2 (field-aware input): its golden check runs every
        # record with its name (invalid/golden-format-2-* change a name).
        data = (FIXTURES / "valid" / "format-2.swm").read_bytes()
        m = bundlecheck.check_bundle(data, golden=HAVE_ORT)
        self.assertEqual(m["format"], 2)
        files = bundlecheck.read_tar(data)
        vectors = bundlecheck.parse_vectors(files["vectors.jsonl"], fmt=2)
        self.assertTrue(any(len(v["name"]) > 32 for v in vectors))
        with self.assertRaises(bundlecheck.BundleError) as ctx:
            bundlecheck.parse_vectors(files["vectors.jsonl"])
        self.assertEqual(ctx.exception.code, "bundle.vectors")
        if HAVE_ORT:
            self.assertLess(bundlecheck.golden(files["model.onnx"], vectors, prefilter_version=1, fmt=2), 1e-4)

    @unittest.skipUnless(HAVE_ORT, "onnxruntime is not installed")
    def test_valid_bundle_golden_difference_is_small(self):
        files = bundlecheck.read_tar((FIXTURES / "valid" / "tiny.swm").read_bytes())
        vectors = bundlecheck.parse_vectors(files["vectors.jsonl"])
        self.assertLess(bundlecheck.golden(files["model.onnx"], vectors, sessions=2), 1e-4)

    def test_every_invalid_case_fails_with_its_code(self):
        self.assertGreaterEqual(len(CASES), 100)
        for name, case in sorted(CASES.items()):
            with self.subTest(case=name):
                data = (FIXTURES / "invalid" / f"{name}.swm").read_bytes()
                if not HAVE_ORT and _needs_runtime(case["code"], data):
                    continue
                with self.assertRaises(bundlecheck.BundleError) as ctx:
                    bundlecheck.check_bundle(data, golden=HAVE_ORT)
                self.assertEqual(ctx.exception.code, case["code"], str(ctx.exception))
                self.assertTrue(str(ctx.exception).startswith(case["code"] + ": "))
                self.assertLessEqual(len(str(ctx.exception).encode()), bundlecheck.MAX_MESSAGE_BYTES)

    def test_oversized_bundle(self):
        with self.assertRaises(bundlecheck.BundleError) as ctx:
            bundlecheck.check_bundle(b"\0" * (bundlecheck.MAX_BUNDLE_BYTES + 512), golden=False)
        self.assertEqual(ctx.exception.code, "bundle.size")


class Manifest(unittest.TestCase):
    def test_example_manifest_is_valid(self):
        data = (REPO / "dev-docs" / "contracts" / "model-bundle" / "manifest.example.json").read_bytes()
        m = bundlecheck.check_manifest(data)
        self.assertEqual(m["format"], 1)

    def test_strict_json(self):
        for bad in ('{"a": 1, "a": 2}', '{"a": {"b": 1, "b": 1}}', '[{"y": 1, "y": 2}]',
                    '{"a": NaN}', '{"a": 1e999}', '{} {}', '"\\ud800"'):
            with self.subTest(text=bad), self.assertRaises((ValueError, UnicodeEncodeError)):
                bundlecheck.parse_json(bad)

    def test_canonical_base64(self):
        self.assertEqual(bundlecheck.decode_base64("YWJj"), b"abc")
        self.assertEqual(bundlecheck.decode_base64(""), b"")
        for bad in ("YWJ", "YW=j", "YWJ=", "Y W=", "YQ==YQ=="):
            self.assertIsNone(bundlecheck.decode_base64(bad), bad)


if __name__ == "__main__":
    unittest.main()
