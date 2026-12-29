"""Tests of the CRS regression-test adapter (adapters.CrsRegressionTests) and of the split rule that makes a source
added after the test set give way to it (split.ADDED_SOURCES).

Run: scripts/check pipeline. The CRS tree here is a made-up fixture repository in go-ftw's layout; nothing of the
real CRS is copied.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import adapters, augment, records, split  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402

RCE = "tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE"
STAGE = """      - input:
          dest_addr: "127.0.0.1"
          method: "{method}"
          port: 80
          headers:
            User-Agent: "{ua}"
            Host: "localhost"
{accept}{extra}          uri: "{uri}"
{data}          version: "HTTP/1.1"
        output:
          log:
            {log}
"""


DEFAULT_ACCEPT = ("            Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,"
                  "image/png,*/*;q=0.5\n")


def stage(method="GET", uri="/get", data=None, log="expect_ids: [932001]", extra="", ua="OWASP CRS test agent",
          accept=DEFAULT_ACCEPT):
    return STAGE.format(method=method, uri=uri, log=log, extra=extra, ua=ua, accept=accept,
                        data=f"          data: '{data}'\n" if data is not None else "")


def test_file(rule, stages):
    tests = "".join(f"  - test_id: {i}\n    stages:\n{s}" for i, s in enumerate(stages, 1))
    return f"---\nmeta:\n  author: fixture\nrule_id: {rule}\ntests:\n{tests}"


FILES = {
    f"{RCE}/932001.yaml": test_file(932001, [
        stage(uri="/get?x=fixture-probe-one"),                               # attack, query
        stage("POST", "/post", data="cmd=fixture-probe-two"),                 # attack, form body without type
        stage(uri="/get?x=harmless", log="no_expect_ids: [932001]"),          # false-positive test: benign
        stage(uri="/get?x=other", log="expect_ids: [920100]"),                # another family's rule
        stage(uri="/get?x=none", log="{}"),                                   # no expectation
        stage("POST", "/post", data='{"a":"fixture-probe-three"}',
              extra='            Content-Type: "application/json"\n'),        # attack, own content type
        stage(ua="fixture-agent; cat /etc/passwd",
              accept='            Accept: "*/*"\n'),                          # attack in the User-Agent
    ]),
    f"{RCE}/positivetest.yaml.skeleton": "not a test file\n",
    "tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI/942001.yaml": test_file(942001, [
        stage(uri="/get?x=sqli", log="expect_ids: [942001]")]),
    "rules/REQUEST-932-APPLICATION-ATTACK-RCE.conf": "not read\n",
}


def repo(path, files):
    for rel, text in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(path), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_AUTHOR_DATE": "2026-12-10T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-10T00:00:00Z"}

    def git(*args):
        return subprocess.run(["git", "-C", str(path), "-c", "commit.gpgsign=false", *args],
                              check=True, capture_output=True, env=env).stdout.decode().strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "fixture")
    return git("rev-parse", "HEAD")


class Adapter(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-crs-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.pin = repo(self.tmp / "sources" / "crs-regression-tests", FILES)
        real = Manifest().source("crs-regression-tests")
        self.source = dict(real, pin=self.pin)

    def read(self, source=None):
        rep = {}
        out = list(adapters.ADAPTERS["crs-regression-tests"].read(source or self.source, self.tmp, None, rep))
        return out, rep

    def test_reads_the_attack_stages_of_family_932_only(self):
        out, rep = self.read()
        self.assertEqual([r["id"] for r in out],
                         [f"crs-regression-tests/{RCE}/932001.yaml:{i}:0" for i in (1, 2, 6, 7)])
        self.assertEqual({r["label"] for r in out}, {"cmdi"})
        self.assertEqual({r["group"] for r in out}, {f"crs-regression-tests/{RCE}/932001.yaml"})
        self.assertEqual({r["licence"] for r in out}, {"Apache-2.0"})
        self.assertEqual(rep["commit"], self.pin)
        self.assertEqual(rep["not_read"], {"expect_no_match": 1, "expect_other_rules": 1, "no_expectation": 1,
                                           "encoded_request": 0})
        self.assertEqual(list(rep["files"]), [f"{RCE}/932001.yaml"])  # the skeleton and 942 are not selected

    def test_request_parts(self):
        out, rep = self.read()
        get, form, js, in_ua = (records.request_parts(r) for r in out)
        self.assertEqual(get[:2], (b"GET", b"/get?x=fixture-probe-one"))
        self.assertEqual(get[4], "none")
        self.assertEqual(form[3], b"cmd=fixture-probe-two")
        self.assertEqual(form[4], "complete")
        self.assertIn((b"Content-Type", b"application/x-www-form-urlencoded"), form[2])
        self.assertIn((b"Content-Type", b"application/json"), js[2])
        self.assertEqual(sum(k == b"Content-Type" for k, _ in js[2]), 1)
        self.assertEqual(rep["content_type_added"], 1)
        # The constant test agent never reaches a record; equal requests get equal browser values.
        for _m, _t, headers, _b, _s in (get, form, js):
            ua = [v for k, v in headers if k.lower() == b"user-agent"]
            self.assertEqual(len(ua), 1)
            self.assertIn(ua[0], adapters.LAB_USER_AGENTS)
        self.assertEqual(rep["user_agent_replaced"], 3)

    def test_a_tests_own_user_agent_is_kept(self):
        # The attack is in the User-Agent: it must reach the record, or the record is a cmdi with no payload.
        out, _rep = self.read()
        headers = records.request_parts(out[3])[2]
        self.assertIn((b"User-Agent", b"fixture-agent; cat /etc/passwd"), headers)

    def test_the_default_accept_becomes_the_browsers(self):
        out, rep = self.read()
        accepts = [[v for k, v in records.request_parts(r)[2] if k.lower() == b"accept"] for r in out]
        browser = adapters.CrsRegressionTests.BROWSER_ACCEPT
        self.assertEqual(accepts, [[browser], [browser], [browser], [b"*/*"]])  # a test's own Accept is kept
        self.assertEqual(rep["accept_replaced"], 3)

    def test_encoded_requests_are_counted_not_read(self):
        files = {f"{RCE}/932002.yaml": test_file(932002, [
            stage().replace('          uri: "/get"\n', '          encoded_request: "R0VUIC8gSFRUUC8xLjENCg0K"\n')])}
        source = dict(self.source, pin=repo(self.tmp / "other" / "sources" / "crs-regression-tests", files))
        rep = {}
        out = list(adapters.ADAPTERS["crs-regression-tests"].read(source, self.tmp / "other", None, rep))
        self.assertEqual(out, [])
        self.assertEqual(rep["not_read"]["encoded_request"], 1)

    def test_a_family_without_a_class_fails(self):
        source = dict(self.source, paths=["tests/regression/tests/**/*.yaml"])
        with self.assertRaisesRegex(adapters.SourceError, "no class for test directory 'REQUEST-942"):
            self.read(source)

    def test_the_pin_must_be_in_the_clone(self):
        with self.assertRaises(adapters.SourceError):
            self.read(dict(self.source, pin="0" * 40))

    def test_a_malformed_test_file_fails(self):
        files = {f"{RCE}/932003.yaml": "---\nmeta: {}\n"}
        source = dict(self.source, pin=repo(self.tmp / "bad" / "sources" / "crs-regression-tests", files))
        with self.assertRaisesRegex(adapters.SourceError, "not a go-ftw test file"):
            list(adapters.ADAPTERS["crs-regression-tests"].read(source, self.tmp / "bad", None, {}))


def field(kind, name, decoded):
    f = records.put_bytes(records.put_bytes({"kind": kind}, "name", name), "decoded", decoded)
    f["windows"] = [0, 1]
    return f


def extracted(rid, source, label, fields, key=None):
    return {"id": rid, "source": source, "licence": "x", "label": label, "group": rid.rsplit(":", 2)[0],
            "partial_parse": False, "dedup_key": key or rid, "payload_fields": None, "windows": len(fields),
            "fields": [field(*f) for f in fields]}


class GiveWay(unittest.TestCase):
    """split: a record of an added source gives way to test, by key or by payload."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-crs-split-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.manifest = Manifest()
        crs = "crs-regression-tests/x/932001.yaml"
        self.crs = [
            extracted(f"{crs}:1:0", "crs-regression-tests", "cmdi", [("path", b"", b"/get"), ("query", b"x", b";cat /etc/passwd")]),
            extracted(f"{crs}:2:0", "crs-regression-tests", "cmdi", [("path", b"", b"/get"), ("query", b"x", b"|id")], key="shared"),
            extracted(f"{crs}:3:0", "crs-regression-tests", "cmdi", [("path", b"", b"/get"), ("query", b"x", b";uname -a")]),
        ]
        self.test = [
            extracted("attack-lab-test/r/nuclei-tags/1", "attack-lab-test", "cmdi",
                      [("path", b"", b"/vuln"), ("query", b"q", b";CAT /etc/passwd")]),   # folds to crs 1's payload
            extracted("attack-lab-test/r/nuclei-tags/2", "attack-lab-test", "cmdi", [("path", b"", b"/x")], key="shared"),
        ]
        self.inputs = []
        for name, recs in (("crs-regression-tests", self.crs), ("attack-lab-test", self.test)):
            path = self.tmp / f"{name}.jsonl.gz"
            records.write_jsonl_gz(path, recs)
            self.inputs.append((name, path))

    def test_left_out_by_key_and_by_payload_only(self):
        got = split.added_source_overlap(self.manifest, self.inputs, "public")
        self.assertEqual(got, {self.crs[0]["id"]: ("crs-regression-tests", "test_payload"),
                               self.crs[1]["id"]: ("crs-regression-tests", "test_key")})

    def test_a_near_duplicate_is_kept(self):
        # `;uname -a` is a near duplicate of nothing here, and `;uname -r` in test would not match it either.
        self.test.append(extracted("attack-lab-test/r/nuclei-tags/3", "attack-lab-test", "cmdi",
                                   [("query", b"q", b";uname -r")]))
        records.write_jsonl_gz(self.inputs[1][1], self.test)
        got = split.added_source_overlap(self.manifest, self.inputs, "public")
        self.assertNotIn(self.crs[2]["id"], got)

    def test_other_sources_never_give_way_here(self):
        renamed = [dict(r, source="payloadsallthethings") for r in self.crs]
        records.write_jsonl_gz(self.inputs[0][1], renamed)
        self.assertEqual(split.added_source_overlap(self.manifest, [("payloadsallthethings", self.inputs[0][1]),
                                                                    self.inputs[1]], "public"), {})

    def test_fold_hash_is_augments(self):
        for v in (b";id", b"|CAT /etc/passwd", b"\xff\xfe"):
            self.assertEqual(split.fold_hash(v), augment.payload_hash(v))

    def test_check_files_fails_on_a_test_payload_in_train(self):
        d = self.tmp / "split"
        d.mkdir()
        records.write_jsonl_gz(d / "train.jsonl.gz", [self.crs[0]])
        records.write_jsonl_gz(d / "validation.jsonl.gz", [])
        records.write_jsonl_gz(d / "test.jsonl.gz", self.test[:1])
        errors = split.check_files(self.manifest, d, "public")
        self.assertIn(f"train: record {self.crs[0]['id']}: a source added after the test set carries a test "
                      f"attack's payload", errors)
        records.write_jsonl_gz(d / "train.jsonl.gz", [self.crs[2]])
        self.assertFalse([e for e in split.check_files(self.manifest, d, "public") if "added after" in e])


if __name__ == "__main__":
    unittest.main()
