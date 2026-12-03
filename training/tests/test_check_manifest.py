"""Tests for training/scripts/check_manifest.py.

Run: python3 -I -m unittest discover -s training/tests -t training/tests
(or scripts/check manifest, which also checks the real manifest).

Each file in manifests/ except valid.yaml breaks exactly one rule; the test
asserts that the checker reports that rule and nothing else.
"""

import contextlib
import io
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
TRAINING = HERE.parent
sys.path.insert(0, str(TRAINING / "scripts"))

import check_manifest as cm  # noqa: E402

MANIFESTS = HERE / "manifests"

# File name -> a substring of the single expected error.
NEGATIVE = {
    "duplicate-name.yaml": "duplicate name",
    "live-public-model.yaml": "must have public_model false",
    "live-missing-storage.yaml": "need storage",
    "unknown-licence-train.yaml": "licence unknown requires use eval_only",
    "eval-only-outcome-train.yaml": "outcome eval_only requires use eval_only",
    "excluded-train.yaml": "outcome excluded requires use eval_only",
    "public-missing-pin.yaml": "public sources need a pin",
    "public-missing-licence-url.yaml": "public sources need licence_url",
    "github-short-pin.yaml": "40-digit commit SHA",
    "public-model-eval-only.yaml": "public_model true requires use train",
    "unknown-key.yaml": "unknown key usage",
    "bad-enum.yaml": "use must be one of train, eval_only",
}

# Errors that come in pairs because one mistake breaks two fields.
EXTRA_ALLOWED = {
    "live-missing-storage.yaml": ["need max_age_days"],
}


def errors_of(name):
    return cm.check(cm.load(MANIFESTS / name), name)


class ManifestRules(unittest.TestCase):
    def test_real_manifest_is_valid(self):
        self.assertEqual(cm.check(cm.load(cm.DEFAULT_MANIFEST)), [])

    def test_valid_fixture(self):
        self.assertEqual(errors_of("valid.yaml"), [])

    def test_every_fixture_is_covered(self):
        on_disk = {p.name for p in MANIFESTS.glob("*.yaml")}
        self.assertEqual(on_disk, set(NEGATIVE) | {"valid.yaml", "duplicate-key.yaml"})

    def test_negative_fixtures(self):
        for name, expected in NEGATIVE.items():
            with self.subTest(name):
                errors = errors_of(name)
                self.assertTrue(any(expected in e for e in errors), errors)
                others = [
                    e for e in errors
                    if expected not in e
                    and not any(x in e for x in EXTRA_ALLOWED.get(name, []))
                ]
                self.assertEqual(others, [], f"{name} breaks more than one rule")

    def test_duplicate_yaml_key_is_rejected(self):
        with self.assertRaisesRegex(cm.yaml.YAMLError, "duplicate key 'use'"):
            cm.load(MANIFESTS / "duplicate-key.yaml")

    def test_dates_stay_strings(self):
        doc = cm.load(MANIFESTS / "valid.yaml")
        self.assertEqual(doc["sources"][0]["licence_review"]["reviewed_at"], "2026-12-03")


class ExitCodes(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cm.main(["check_manifest.py", *args])
        return code, out.getvalue(), err.getvalue()

    def test_valid(self):
        code, out, _ = self.run_main(str(MANIFESTS / "valid.yaml"))
        self.assertEqual(code, 0)
        self.assertIn("valid", out)

    def test_invalid(self):
        code, _, err = self.run_main(str(MANIFESTS / "excluded-train.yaml"))
        self.assertEqual(code, 1)
        self.assertIn("excluded", err)

    def test_duplicate_key(self):
        code, _, err = self.run_main(str(MANIFESTS / "duplicate-key.yaml"))
        self.assertEqual(code, 1)
        self.assertIn("invalid YAML", err)

    def test_missing_file(self):
        code, _, err = self.run_main(str(MANIFESTS / "absent.yaml"))
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    def test_usage(self):
        self.assertEqual(self.run_main("a", "b")[0], 2)
        self.assertEqual(self.run_main("--help")[0], 2)


class SchemaInSync(unittest.TestCase):
    """The hand-written checks must describe the same shape as the schema."""

    @classmethod
    def setUpClass(cls):
        path = TRAINING / "data" / "manifest.schema.json"
        cls.schema = json.loads(path.read_text(encoding="utf-8"))
        cls.source = cls.schema["$defs"]["source"]
        cls.props = cls.source["properties"]

    def test_top_level(self):
        self.assertEqual(set(self.schema["properties"]), cm.TOP_FIELDS)
        self.assertEqual(set(self.schema["required"]), cm.TOP_FIELDS)
        self.assertEqual(self.schema["properties"]["version"]["const"], cm.VERSION)

    def test_source_fields(self):
        self.assertEqual(set(self.source["required"]), cm.SOURCE_REQUIRED)
        self.assertEqual(set(self.props), cm.SOURCE_REQUIRED | cm.SOURCE_OPTIONAL)

    def test_nested_fields(self):
        gen = self.props["generator"]
        self.assertEqual(set(gen["properties"]), cm.GENERATOR_FIELDS)
        self.assertEqual(set(gen["required"]), cm.GENERATOR_FIELDS)
        tgt = self.props["targets"]["items"]
        self.assertEqual(set(tgt["properties"]), cm.TARGET_FIELDS)
        self.assertEqual(set(tgt["required"]), cm.TARGET_FIELDS)
        rev = self.props["licence_review"]
        self.assertEqual(set(rev["properties"]), cm.REVIEW_FIELDS)
        self.assertEqual(set(rev["required"]), cm.REVIEW_FIELDS)

    def test_enums(self):
        self.assertEqual(tuple(self.props["kind"]["enum"]), cm.KINDS)
        self.assertEqual(tuple(self.props["use"]["enum"]), cm.USES)
        self.assertEqual(tuple(self.props["licence_review"]["properties"]["outcome"]["enum"]), cm.OUTCOMES)
        self.assertEqual(self.props["split_hint"]["anyOf"][1]["const"], cm.SPLIT_HINTS[0])

    def test_patterns(self):
        defs = self.schema["$defs"]
        self.assertEqual(defs["name"]["pattern"], cm.NAME_RE.pattern)
        self.assertEqual(defs["url"]["pattern"], cm.URL_RE.pattern)
        self.assertEqual(defs["date"]["pattern"], cm.DATE_RE.pattern)
        self.assertEqual(self.props["sha256"]["anyOf"][1]["pattern"], cm.SHA256_RE.pattern)


if __name__ == "__main__":
    unittest.main()
