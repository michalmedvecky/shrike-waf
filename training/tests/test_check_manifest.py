"""Tests for training/scripts/check_manifest.py.

Run: python3 -I -B -m unittest discover -s training/tests -t training/tests
(or scripts/check manifest, which also checks the real manifest).

valid.yaml is a small manifest that uses every kind of source. Each other
file in manifests/ is valid.yaml with one change that breaks exactly one
rule; the test asserts that the checker reports that rule and nothing else.
There is one fixture per rule, so removing any rule fails a test.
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

# File name (without .yaml) -> a substring of the single expected error.
NEGATIVE = {
    # Schema.
    "unknown-key": "unknown key use",
    "bad-enum": "split must be one of auto, transfer, test, none",
    "version-2": "version must be 1",
    "empty-sources": "sources must be a non-empty list",
    "max-age-zero": "max_age_days must be a whole number of days, at least 1",
    # Rule 1.
    "duplicate-name": "duplicate name",
    # Rules 2 and 3: live traffic.
    "live-public-model": "live_traffic sources must have public_model false",
    "live-missing-storage": "live_traffic sources need storage",
    "live-missing-max-age": "live_traffic sources need max_age_days",
    "live-remote-origin": "live_traffic sources must have origin local",
    "live-not-private": "live_traffic sources must have licence private",
    "storage-not-live": "storage applies only to live_traffic sources",
    "max-age-not-live": "max_age_days applies only to live_traffic sources",
    "private-not-live": "licence private is only for live_traffic sources",
    # Rules 4 to 7: licence review and split.
    "unknown-licence-auto": "licence unknown requires split test or none",
    "eval-only-outcome-auto": "outcome eval_only requires split test",
    "excluded-not-none": "outcome excluded requires split none",
    "proposed-outcome-auto": "outcome proposed requires split test or none",
    "public-model-not-auto": "public_model true requires split auto",
    # Rule 24: transfer sets.
    "transfer-not-benign": "split transfer requires kind benign and live_traffic false",
    "unknown-licence-transfer": "licence unknown requires split test or none",
    "transfer-missing-attribution": "need attribution for the model card",
    # Rules 8 to 14: pins and provenance.
    "public-missing-pin": "public sources need a pin",
    "public-missing-licence-url": "public sources need licence_url",
    "github-http-origin": "GitHub origin must use https",
    "github-branch-pin": "pin of a GitHub source must be a full 40-digit commit SHA",
    "github-licence-url-unpinned": "licence_url of a GitHub source must point at the pinned commit",
    "missing-attribution": "need attribution for the model card",
    "local-with-pin": "pin applies only to public sources",
    "paths-without-commit": "paths applies only to sources pinned by a full commit SHA",
    "sha256-with-commit": "sha256 applies only to downloads without a commit pin",
    "download-missing-sha256": "downloads without a commit pin need sha256",
    "generator-http-origin": "GitHub origin of tool must use https",
    "generator-branch-pin": "pin of tool must be a full 40-digit commit SHA",
    "target-tag-pin": "pin of app must be a full 40-digit commit SHA",
    "generator-licence-url-unpinned": "licence_url of tool must point at its pinned commit",
    # Rules 15 to 19: derived sources.
    "input-self": "inputs must not name the source itself",
    "input-unknown": "input example-missing is not a source in this manifest",
    "input-split-less-restrictive": "split auto is less restrictive than input example-download",
    "input-not-public": "public_model true requires every input to have public_model true; example-corpus",
    "input-live-not-live": "input example-live is live traffic, so this source must have live_traffic true",
    "inputs-on-public-source": "inputs applies only to local sources",
    # Rules 21 and 22: hosts.
    "hosts-on-public-source": "hosts applies only to local sources",
    "host-in-two-sources": "host app.lab.test is also in source example-derived",
    "host-train-and-test": "host app.lab.test is also in source example-derived",
    # runs (the attack lab).
    "runs-on-public-source": "runs applies only to local sources",
    "runs-bad-commit": "lab_commit must be a full 40-digit commit SHA",
    "runs-bad-stamp": "run must be a run stamp",
    # Rule 20: volume.
    "expected-requests-missing": "need expected_requests",
    "expected-requests-on-attack": "remove it from attack sources",
}


def errors_of(name):
    return cm.check(cm.load(MANIFESTS / f"{name}.yaml"), name)


class ManifestRules(unittest.TestCase):
    def test_real_manifest_is_valid(self):
        self.assertEqual(cm.check(cm.load(cm.DEFAULT_MANIFEST)), [])

    def test_valid_fixture(self):
        self.assertEqual(errors_of("valid"), [])

    def test_every_fixture_is_covered(self):
        on_disk = {p.stem for p in MANIFESTS.glob("*.yaml")}
        self.assertEqual(on_disk, set(NEGATIVE) | {"valid", "duplicate-key"})

    def test_negative_fixtures(self):
        for name, expected in NEGATIVE.items():
            with self.subTest(name):
                errors = errors_of(name)
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(expected, errors[0])

    def test_duplicate_yaml_key_is_rejected(self):
        with self.assertRaisesRegex(cm.yaml.YAMLError, "duplicate key 'split'"):
            cm.load(MANIFESTS / "duplicate-key.yaml")

    def test_dates_stay_strings(self):
        doc = cm.load(MANIFESTS / "valid.yaml")
        self.assertEqual(doc["sources"][0]["licence_review"]["reviewed_at"], "2026-12-03")

    def test_github_host_is_matched_case_insensitively(self):
        doc = cm.load(MANIFESTS / "github-branch-pin.yaml")
        doc["sources"][0]["origin"] = "https://WWW.GitHub.com/example/payloads"
        errors = cm.check(doc)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("40-digit commit SHA", errors[0])


class ShapeChecks(unittest.TestCase):
    """Each type check of the schema, on a copy of valid.yaml in memory."""

    # (source index in valid.yaml, key path, bad value, expected substring).
    # Sources: 0 example-git, 3 example-derived, 4 example-live.
    CASES = [
        (0, ("description",), None, "missing key description"),
        (0, ("name",), "Bad_Name", "name must be a lowercase RFC 1123 label"),
        (0, ("description",), " ", "description must be a non-empty string"),
        (0, ("kind",), "other", "kind must be one of"),
        (0, ("origin",), "ftp://example.org/x", "origin must be an http(s) URL or local"),
        (0, ("pin",), "", "pin must be null or a non-empty string"),
        (0, ("paths",), [], "paths must be a non-empty list"),
        (0, ("sha256",), "abc", "sha256 must be null or 64 lowercase hex digits"),
        (0, ("licence",), "", "licence must be a non-empty string"),
        (0, ("licence_url",), "ftp://example.org/x", "licence_url must be null or an http(s) URL"),
        (0, ("attribution",), "", "attribution must be null or a non-empty string"),
        (0, ("licence_review",), "cleared", "licence_review: must be a mapping"),
        (0, ("licence_review", "outcome"), "maybe", "licence_review.outcome: must be one of"),
        (0, ("licence_review", "notes"), "", "licence_review.notes: must be a non-empty string"),
        (0, ("licence_review", "reviewed_at"), "03.12.2026", "licence_review.reviewed_at: must be a date"),
        (0, ("live_traffic",), "no", "live_traffic must be true or false"),
        (3, ("generators",), "tool", "generators: must be a non-empty list"),
        (3, ("generators", 0), "tool", "generators[0]: must be a mapping"),
        (3, ("generators", 0, "name"), "", "generators[0].name: must be a non-empty string"),
        (3, ("generators", 0, "origin"), "ftp://example.org/x", "generators[0].origin: must be an http(s) URL"),
        (3, ("inputs",), ["Not A Name"], "inputs must be a non-empty list of source names"),
        (3, ("hosts",), ["Not_A_Host"], "hosts must be a non-empty list of distinct lowercase host names"),
        (3, ("hosts",), ["a.lab.test", "a.lab.test"], "hosts must be a non-empty list of distinct"),
        (3, ("expected_requests",), -1, "expected_requests must be a whole number"),
        (4, ("storage",), "", "storage must be a non-empty string"),
    ]

    def test_cases(self):
        for index, path, value, expected in self.CASES:
            with self.subTest(path=path, value=value):
                doc = cm.load(MANIFESTS / "valid.yaml")
                obj = doc["sources"][index]
                for key in path[:-1]:
                    obj = obj[key]
                if value is None:
                    del obj[path[-1]]
                else:
                    obj[path[-1]] = value
                errors = cm.check(doc)
                self.assertTrue(any(expected in e for e in errors), errors)

    def test_source_must_be_a_mapping(self):
        doc = cm.load(MANIFESTS / "valid.yaml")
        doc["sources"][0] = "example-git"
        self.assertTrue(any("sources[0]: must be a mapping" in e for e in cm.check(doc)))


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
        code, _, err = self.run_main(str(MANIFESTS / "excluded-not-none.yaml"))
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
        gen = self.props["generators"]["items"]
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
        self.assertEqual(tuple(self.props["split"]["enum"]), cm.SPLITS)
        self.assertEqual(tuple(self.props["licence_review"]["properties"]["outcome"]["enum"]), cm.OUTCOMES)

    def test_patterns(self):
        defs = self.schema["$defs"]
        self.assertEqual(defs["name"]["pattern"], cm.NAME_RE.pattern)
        self.assertEqual(defs["url"]["pattern"], cm.URL_RE.pattern)
        self.assertEqual(defs["date"]["pattern"], cm.DATE_RE.pattern)
        self.assertEqual(self.props["sha256"]["anyOf"][1]["pattern"], cm.SHA256_RE.pattern)
        self.assertEqual(self.props["hosts"]["items"]["pattern"], cm.HOST_RE.pattern)


if __name__ == "__main__":
    unittest.main()
