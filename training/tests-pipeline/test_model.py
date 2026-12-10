"""Tests of the W11 stages train and export, end to end on the fixtures.

Run: scripts/check pipeline. CPU only, fixed seeds, under a minute: the
fixture data is tiny and the model trains for two epochs, which is enough to
exercise every stage, not to learn anything (spec 10.1).
"""

import base64
import contextlib
import gzip
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import fixtures  # noqa: E402

try:
    import onnx  # noqa: F401
    import onnxruntime  # noqa: F401
    import torch  # noqa: F401
except ImportError as e:  # the lock file installs all three
    raise unittest.SkipTest(f"the model stages need training/requirements.lock: {e}") from None

import shrike_core  # noqa: E402
from shrike_training import bundlecheck, cli, data, export, records  # noqa: E402
from shrike_training import model as M  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import StageError  # noqa: E402

EPOCHS = "2"




def _run(cls, edit=None, stages=()):
    cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-model-"))
    cls.raw = cls.tmp / "raw"
    cls.work = cls.tmp / "work"
    pin = fixtures.build_raw(cls.raw)
    cls.manifest_path = fixtures.manifest(cls.tmp / "manifest.yaml", pin, edit)
    cls.manifest = Manifest(cls.manifest_path)
    steps = [["run", "--raw", str(cls.raw)], ["train", "--epochs", EPOCHS, "--device", "cpu"], ["export"]]
    steps += [[s, "--workers", "2"] for s in stages]
    out = io.StringIO()
    for args in steps:
        with contextlib.redirect_stdout(out):
            code = cli.main([args[0], "--manifest", str(cls.manifest_path), "--work", str(cls.work), *args[1:]])
        assert code == 0, f"{args[0]} failed"


class Tiny(unittest.TestCase):
    """One run of the stages, shared by the tests of this class (training is the slow part)."""

    @classmethod
    def setUpClass(cls):
        _run(cls)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def stage(self, name):
        return json.loads((self.work / name / "stage.json").read_text())

    def test_train_report(self):
        rep = self.stage("train")["report"]
        self.assertLessEqual(rep["parameters"], M.MAX_PARAMETERS)
        self.assertEqual(rep["seed"], 20261210)
        self.assertEqual(rep["device"], "cpu")
        self.assertGreater(rep["train_data"]["rows_per_class"]["benign"], 0)
        self.assertGreater(sum(v for k, v in rep["train_data"]["rows_per_class"].items() if k != "benign"), 0)
        lines = (self.work / "train" / "log.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), int(EPOCHS))

    def test_train_is_reproducible_on_cpu(self):
        other = self.tmp / "again"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify"))
        code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs", EPOCHS,
                         "--device", "cpu"])
        self.assertEqual(code, 0)
        self.assertEqual((other / "train" / "weights.npz").read_bytes() == b"", False)
        a = dict(__import__("numpy").load(self.work / "train" / "weights.npz"))
        b = dict(__import__("numpy").load(other / "train" / "weights.npz"))
        self.assertEqual(sorted(a), sorted(b))
        for k in a:
            self.assertTrue((a[k] == b[k]).all(), k)

    def test_export_passes_the_engine_checks(self):
        model = (self.work / "export" / "model.onnx").read_bytes()
        bundlecheck.check_model_proto(model)
        bundlecheck.check_session_io(model)
        self.assertEqual(M.check_quantised(__import__("onnx").load_from_string(model)), [])
        rep = self.stage("export")["report"]
        self.assertEqual(rep["opset"], 17)
        self.assertTrue(rep["quantisation"]["passed"])
        self.assertLessEqual(rep["quantisation"]["loss"], 0.005)

    def test_vectors_cover_c6_and_pass_the_golden_check(self):
        vectors = (self.work / "export" / "vectors.jsonl").read_bytes()
        parsed = bundlecheck.parse_vectors(vectors)
        recs = [json.loads(line) for line in vectors.splitlines()]
        self.assertEqual(export.coverage_errors(recs, list(shrike_core.LOCATION_KINDS)), [])
        model = (self.work / "export" / "model.onnx").read_bytes()
        self.assertLessEqual(bundlecheck.golden(model, parsed), 1e-4)
        # Expected probabilities are ONNX Runtime's on one window per call.
        for r in recs[:3]:
            seqs = shrike_core.tokens(r["kind"], base64.b64decode(r["value_base64"]))
            self.assertEqual(len(seqs), len(r["windows"]))

    def test_vectors_never_come_from_sources_outside_the_line(self):
        allowed = {n for n, s in self.manifest.sources.items() if s.get("public_model")}
        values = {base64.b64decode(json.loads(line)["value_base64"])
                  for line in (self.work / "export" / "vectors.jsonl").read_text().splitlines()}
        for split in ("train", "validation", "test"):
            for rec in records.read_jsonl_gz(self.work / "split" / f"{split}.jsonl.gz"):
                if rec["source"] in allowed:
                    continue
                for f in rec["fields"]:
                    v = records.get_bytes(f, "decoded")
                    if len(v) > 24:  # short values occur in the synthetic set by chance
                        self.assertNotIn(v, values, rec["source"])

    def test_verify_vectors_records_the_architecture(self):
        rep = export.verify_run(self.manifest, self.work)
        self.assertTrue(rep["passed"])
        self.assertIn(export.arch(), export.architectures_verified(self.manifest, self.work))

    def test_export_refuses_a_stale_train(self):
        other = self.tmp / "stale"
        shutil.copytree(self.work, other)
        (other / "train" / "weights.npz").write_bytes(b"changed")
        with self.assertRaises(StageError):
            export.run(self.manifest, other, log=lambda *_: None)


class Units(unittest.TestCase):
    def test_benign_wins_a_shared_row(self):
        # Row 0 is a benign request's field and also a payload field (as `Accept: */*`
        # and an LDAP fuzz value were); row 1 only a payload; record 3 an attack request.
        def field(start, count):
            return {"kind": "header", "name": "Accept", "decoded": "x", "windows": [start, count]}

        recs = [
            {"id": "a", "label": "other_attack", "source": "s", "payload_fields": [0], "fields": [field(0, 1)]},
            {"id": "b", "label": "benign", "source": "s", "payload_fields": None, "fields": [field(0, 1)]},
            {"id": "c", "label": "sqli", "source": "s", "payload_fields": [0], "fields": [field(1, 1)]},
            {"id": "d", "label": "xss", "source": "s", "payload_fields": None, "fields": [field(1, 1)]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "t.jsonl.gz"
            records.write_jsonl_gz(path, recs)
            data.records_path_table(path).write_bytes(gzip.compress(bytes(2 * 2 * 3)))
            _table, labels, report = data.load(path, 3)
        self.assertEqual(labels.tolist(), [data.BENIGN, data.CLASS_ID["sqli"]])
        self.assertEqual(report["rows_benign_and_attack"], 1)
        self.assertEqual(report["attack_requests_skipped"], 1)

    def test_threshold_at_fpr(self):
        scores = [i / 100 for i in range(100)]
        t, allowed, ok = data.threshold_at_fpr(scores, 0.05)
        self.assertEqual(allowed, 5)
        self.assertEqual(sum(s >= t for s in scores), 5)
        t, allowed, _ = data.threshold_at_fpr(scores, 1e-4)
        self.assertEqual(allowed, 0)
        self.assertGreater(t, 0.99)
        self.assertEqual(sum(s >= t for s in scores), 0)
        t, _, ok = data.threshold_at_fpr([1.0, 0.2], 1e-4)
        self.assertFalse(ok)

    def test_fitted_thresholds_are_ordered(self):
        import numpy as np

        scores = np.random.default_rng(1).beta(1, 20, 50_000)
        t, _ = data.fit_thresholds(scores)
        bundlecheck.check_order(t)

    def test_request_scores_apply_the_budget(self):
        import numpy as np

        reqs = data.Requests()
        reqs.refs = [[(0, 30), (30, 5)], [(0, 2)]]
        reqs.ids, reqs.label, reqs.meta = ["a", "b"], [0, 0], [{}, {}]
        rows = np.zeros(40)
        rows[33] = 0.9  # beyond the 32-window budget of request a
        s, partial = data.request_scores(rows, reqs)
        self.assertEqual(list(partial), [True, False])
        self.assertEqual(s[0], 0.0)

    def test_quantise_roundtrip(self):
        import numpy as np

        w = np.random.default_rng(0).normal(size=(16, 8)).astype(np.float32)
        q, scale = M.quantise(w, 0)
        self.assertEqual(q.dtype, np.int8)
        self.assertLessEqual(np.abs(q.astype(np.float32) * scale[:, None] - w).max(), scale.max() / 2 + 1e-7)


if __name__ == "__main__":
    unittest.main()
