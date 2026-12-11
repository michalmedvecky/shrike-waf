"""Tests of the W11 stages (train, export, calibrate, evaluate, bundle), end to end on the fixtures.

Run: scripts/check pipeline. CPU only, fixed seeds, under a minute: the
fixture data is tiny and the model trains for two epochs, which is enough to
exercise every stage, not to learn anything (spec 10.1).
"""

import base64
import contextlib
import gzip
import hashlib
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
from shrike_training import bundle, bundlecheck, cli, data, export, records, replay, train  # noqa: E402
from shrike_training import model as M  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import StageError  # noqa: E402

EPOCHS = "2"




def _run(cls, edit=None, stages=("calibrate", "evaluate")):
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
    """One run of every stage, shared by the tests of this class (training is the slow part).

    The CPU-only tiny end-to-end run of spec 10.1: run, train, export,
    calibrate, evaluate, bundle.
    """

    @classmethod
    def setUpClass(cls):
        _run(cls)
        # The CI machine has one architecture; the tests run from a working tree.
        cls.bundle = bundle.run(cls.manifest, cls.work, allow_single_arch=True, allow_dirty=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def stage(self, name):
        return json.loads((self.work / name / "stage.json").read_text())

    def bundle_bytes(self):
        return (self.work / "bundle" / self.bundle["file"]).read_bytes()

    def test_calibrate(self):
        rep = self.stage("calibrate")["report"]
        bundlecheck.check_order(rep["thresholds"])
        self.assertGreater(rep["benign_requests"], 0)
        self.assertLessEqual(rep["engine_vs_pipeline_max_difference"], 1e-4)
        self.assertTrue(rep["engine_vs_pipeline_windows_equal"])
        self.assertEqual(rep["resolution"], 1 / rep["benign_requests"])
        h = rep["how"]["medium"]["block"]
        self.assertAlmostEqual(h["upper_bound_95"], data.upper_bound_95(h["at_or_above"], h["requests"]))

    def test_evaluate(self):
        rep = self.stage("evaluate")["report"]
        self.assertFalse(rep["evaluation"]["gates_passed"])  # the benign test set is far below 1M
        self.assertTrue(any("1,000,000" in g for g in rep["gaps"]))
        b = rep["sets"]["benign"]
        self.assertGreater(b["requests"], 0)
        self.assertEqual(set(b["per_source"]), set(b["sources"]))
        self.assertEqual(sum(v["requests"] for v in b["per_source"].values()), b["requests"])
        self.assertEqual(sum(v["false_positives_at_block"] for v in b["per_source"].values()),
                         b["false_positives_at_block"])
        self.assertGreater(rep["sets"]["validation_proxy"]["requests"], 0)
        self.assertGreater(rep["sets"]["validation_proxy_evasion"]["requests"], 0)
        self.assertIn("# Evaluation report", (self.work / "evaluate" / "report.md").read_text())
        results = {g["gate"]: g["result"] for g in rep["gates"]}
        self.assertEqual(results["Regression against the previous released model"], "not applicable")

    def test_bundle_passes_every_check_and_is_canonical(self):
        b = self.bundle_bytes()
        m = bundlecheck.check_bundle(b, golden=True)
        self.assertEqual(m["thresholds"], self.stage("calibrate")["report"]["thresholds"])
        self.assertEqual(m["training_data_manifest_sha256"], self.manifest.sha256)
        self.assertEqual(self.bundle["digest"], "sha256:" + hashlib.sha256(b).hexdigest())
        # C6 CI check c: the bundle stage twice gives the same bytes.
        again = bundle.run(self.manifest, self.work, allow_single_arch=True, allow_dirty=True)
        self.assertEqual(again["digest"], self.bundle["digest"])
        self.assertEqual(self.bundle_bytes(), b)

    def test_model_card(self):
        files = bundlecheck.read_tar(self.bundle_bytes())
        card = files["MODEL_CARD.md"].decode()
        self.assertEqual(bundle.card_errors(card), [])  # C6 CI check f
        self.assertTrue(card.startswith("# general 0.1.0\n"))
        self.assertIn("PayloadsAllTheThings, Copyright (c) 2019 Swissky, MIT License", card)
        self.assertIn("1,000,000", card)

    def test_card_errors(self):
        good = "# x 1.0.0\n\n" + "\n\n".join(h + "\n\ntext" for h in bundle.CARD_HEADINGS) + "\n"
        self.assertEqual(bundle.card_errors(good, host="buildhost"), [])
        self.assertTrue(bundle.card_errors(good.replace("## Thresholds\n", ""), host="buildhost"))
        self.assertTrue(bundle.card_errors(good + "built 2026-12-10T10:00\n", host="buildhost"))
        self.assertTrue(bundle.card_errors(good + "from /home/me/work\n", host="buildhost"))
        self.assertTrue(bundle.card_errors(good + "on buildhost\n", host="buildhost"))

    def test_bundle_needs_both_architectures(self):
        with self.assertRaises(StageError):
            bundle.run(self.manifest, self.work, allow_dirty=True)

    def test_replay_agrees_with_the_pipeline(self):
        # A placed payload scores in the engine as its fields' windows score in ONNX Runtime.
        import numpy as np

        raw = replay.Raw(self.work)
        rec = next(r for r in records.read_jsonl_gz(self.work / "split" / "validation.jsonl.gz")
                   if r["label"] != "benign" and r["fields"][0]["windows"][1])
        req, _kind = replay.placed_request(raw, rec)
        # Twice: without the score cache the second replay scores the same windows again.
        o, again = replay.score(self.work / "calibrate" / "candidate.swm", [req, req], 1)
        self.assertEqual(o, again)
        self.assertFalse(o["partial"])
        fields, _ = shrike_core.normalise(*records.request_parts({"request": req}))
        seqs = [seq for k, _n, _r, d in fields for seq in shrike_core.tokens(k, d)]
        own = export.window_scores((self.work / "export" / "model.onnx").read_bytes(), np.array(seqs)).max()
        self.assertAlmostEqual(o["score"], own, delta=1e-4)
        self.assertEqual(o["windows"], len(seqs))

    def test_a_request_over_the_budget_is_detected_not_blocked(self):
        # Spec 9.1, engine-ml decide: over max_windows the request is raised to detect, never blocked for it.
        words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
        query = "&".join(f"p{i}=" + "+".join(words[(i + j) % 8] + str(i) for j in range(6)) for i in range(40))
        req = replay.as_request(b"GET", ("/search?" + query).encode(), [(b"Host", b"a.test")], b"", "none")
        t = {"detect": 0.999999, "block": 1.0}
        (o,) = replay.score(self.work / "calibrate" / "candidate.swm", [req], 1, thresholds=t)
        self.assertTrue(o["partial"])
        self.assertEqual(o["windows"], 32)
        self.assertGreaterEqual(o["score"], t["detect"])  # a detection
        self.assertEqual(o["verdict"], "pass")            # not a block
        fit, how = data.fit_thresholds([0.1, 0.2, 1.0], [False, False, True])
        self.assertLess(fit["medium"]["block"], 1.0)      # the partial request does not count at block
        self.assertFalse(how["medium"]["detect"]["attainable"])

    def test_bundle_refuses_a_tree_with_changes_or_mixed_stages(self):
        import subprocess

        repo = self.tmp / "repo"
        repo.mkdir(exist_ok=True)
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.test", "PATH": __import__("os").environ["PATH"]}
        for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, env=env)
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        work = self.tmp / "chain"
        for stage in bundle.CHAIN:
            (work / stage).mkdir(parents=True, exist_ok=True)
            (work / stage / "stage.json").write_text(json.dumps({"code": {"commit": head, "dirty": False}}))
        self.assertEqual(bundle.source_commit(work, repo=repo), head)
        (work / "train" / "stage.json").write_text(json.dumps({"code": {"commit": "1" * 40, "dirty": False}}))
        with self.assertRaises(StageError):  # train ran from another commit
            bundle.source_commit(work, repo=repo)
        (work / "train" / "stage.json").write_text(json.dumps({"code": {"commit": head, "dirty": True}}))
        with self.assertRaises(StageError):  # train ran from a tree with changes
            bundle.source_commit(work, repo=repo)
        (work / "train" / "stage.json").write_text(json.dumps({"code": {"commit": head, "dirty": False}}))
        (repo / "untracked.py").write_text("")
        with self.assertRaises(StageError):  # an untracked file is a change
            bundle.source_commit(work, repo=repo)
        self.assertIn("code", self.stage("train"))  # every stage records its code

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


class TinyTestAttacks(unittest.TestCase):
    """The payload source in split test: attack test set and evasion subset are not empty."""

    @classmethod
    def setUpClass(cls):
        _run(cls, lambda s: s["payloadsallthethings"].update(split="test", public_model=False))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_attack_and_evasion_sets(self):
        rep = json.loads((self.work / "evaluate" / "stage.json").read_text())["report"]
        sets = rep["sets"]
        self.assertGreater(sets["attack"]["requests"], 0)
        self.assertGreater(sets["evasion"]["requests"], 0)
        self.assertEqual(set(sets["evasion"]["per_group"]),
                         {"sql_versioned_comments", "html_entities", "overlong_utf8", "fullwidth"})
        e = rep["evaluation"]
        self.assertEqual(e["attack_requests"], sets["attack"]["requests"])
        self.assertTrue(set(e["detection_rate_per_class"]) <= set(data.CLASSES[1:]))
        self.assertFalse(e["gates_passed"])

    def test_evasion_requests_rebuild_exactly(self):
        raw = replay.Raw(self.work)
        for rec in records.read_jsonl_gz(self.work / "augment" / "test-evasion.jsonl.gz"):
            self.assertEqual(replay.check_variant(rec, replay.variant_request(raw, rec)), [])


class TinyBags(unittest.TestCase):
    """Attack requests without payload_fields train through the multiple-instance loss."""

    @classmethod
    def setUpClass(cls):
        _run(cls, stages=())
        # Attack requests as the attack lab records them: an ordinary request
        # (every value also in curated benign traffic) with one injected field.
        path = cls.work / "augment" / "train.jsonl.gz"
        recs = list(records.read_jsonl_gz(path))
        benign = [r for r in recs if r["source"] == "benign-lab"][:6]
        payload = next(r for r in recs if r["label"] == "sqli" and r.get("payload_fields") == [0] and
                       r["fields"][0]["windows"][1] > 0)
        lab = [dict(r, id=f"{r['id']}-attack", source="payloadsallthethings", label="sqli", payload_fields=None,
                    fields=r["fields"] + [dict(payload["fields"][0], kind="query", name="id")])
               for r in benign[:5]]
        lab.append(dict(benign[5], id=f"{benign[5]['id']}-crawl", source="payloadsallthethings", label="sqli"))
        records.write_jsonl_gz(path, recs + lab)
        doc = json.loads((cls.work / "augment" / "stage.json").read_text())
        from shrike_training import stage

        stage.write_stage(cls.work, "augment", cls.manifest, doc["inputs"], doc["report"])
        code = cli.main(["train", "--manifest", str(cls.manifest_path), "--work", str(cls.work), "--epochs", "1",
                         "--device", "cpu"])
        assert code == 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_bags_are_trained_and_reported(self):
        rep = json.loads((self.work / "train" / "stage.json").read_text())["report"]
        t = rep["train_data"]
        self.assertEqual(t["attack_requests_skipped"], 6)
        self.assertEqual(t["attack_requests_bagged"], 5)
        self.assertEqual(t["attack_requests_no_candidates"], 1)  # the crawl: only ordinary values
        self.assertEqual(rep["bag_class_shares"]["sqli"], 1.0)
        log = json.loads((self.work / "train" / "log.jsonl").read_text().splitlines()[-1])
        self.assertIn("bag_loss", log)
        # Which field each training bag's pick comes from: the injected query value or an ordinary one.
        picks = rep["bag_picks"]["train"]
        self.assertEqual(sum(picks.values()), 5)
        kinds = set(json.loads((self.work / "split" / "stage.json").read_text())["report"]["shrike_core"]["tokens"]
                    ["location_kinds"])
        self.assertTrue(all(k.split(":")[0] in kinds for k in picks), picks)
        self.assertTrue(all(":" in k for k in picks if k.startswith(("header", "cookie"))), picks)

    def test_bags_are_reproducible_on_cpu(self):
        import numpy as np

        other = self.tmp / "again"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify"))
        code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs", "1",
                         "--device", "cpu"])
        self.assertEqual(code, 0)
        a = dict(np.load(self.work / "train" / "weights.npz"))
        b = dict(np.load(other / "train" / "weights.npz"))
        self.assertEqual(sorted(a), sorted(b))
        for k in a:
            self.assertTrue((a[k] == b[k]).all(), k)
        ra = json.loads((self.work / "train" / "stage.json").read_text())["report"]
        rb = json.loads((other / "train" / "stage.json").read_text())["report"]
        self.assertEqual(ra["bag_picks"], rb["bag_picks"])


class _Manifest:
    """The few manifest fields data.load reads."""

    SOURCES = {"lab": {"kind": "benign", "split": "auto", "public_model": True},
               "live": {"kind": "mixed", "split": "auto", "public_model": False},
               "payloads": {"kind": "attack", "split": "auto", "public_model": True},
               "held-out": {"kind": "benign", "split": "test", "public_model": True}}

    def source(self, name):
        return self.SOURCES[name]


def _field(start, count, value="x"):
    return {"kind": "header", "name": "Accept", "decoded": value, "windows": [start, count]}


def _load(recs, rows, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "t.jsonl.gz"
        records.write_jsonl_gz(path, recs)
        data.records_path_table(path).write_bytes(gzip.compress(bytes(2 * rows * 3)))
        return data.load(path, 3, _Manifest(), **kw)


class Units(unittest.TestCase):
    def test_shared_rows_need_curated_benign_groups(self):
        # Row 0: a payload value also in two groups of a curated benign source (as `Accept: */*`
        # was): benign. Row 1: also benign in one curated group only: not trained. Row 2: also
        # in many groups of an uncurated source (live traffic): not trained. Row 3: a payload only.
        def benign(i, src, group, row):
            return {"id": f"b{i}", "label": "benign", "source": src, "group": group, "payload_fields": None,
                    "fields": [_field(row, 1, f"v{row}")]}

        recs = [{"id": f"a{r}", "label": "other_attack", "source": "payloads", "group": "p",
                 "payload_fields": [0], "fields": [_field(r, 1, f"v{r}")]} for r in range(4)]
        recs += [benign(0, "lab", "g1", 0), benign(1, "lab", "g2", 0), benign(2, "lab", "g1", 1)]
        recs += [benign(10 + i, "live", f"h{i}", 2) for i in range(5)]
        recs.append({"id": "req", "label": "xss", "source": "payloads", "group": "p", "payload_fields": None,
                     "fields": [_field(3, 1, "v3")]})
        _table, labels, report = _load(recs, 4)
        attack = data.CLASS_ID["other_attack"]
        self.assertEqual(labels.tolist(), [data.BENIGN, -1, -1, attack])
        self.assertEqual(report["attack_requests_skipped"], 1)
        self.assertEqual([(c["row"], c["resolved"], c["curated_benign_groups"]) for c in report["conflicts"]],
                         [(0, "benign", 2), (1, "not trained", 1), (2, "not trained", 0)])
        self.assertEqual(report["conflicts"][0]["value"], "v0")  # a public source: the value itself
        with self.assertRaises(ValueError):  # 3 conflicts of 4 attack rows: a mislabelled source
            data.check_conflicts(report, "t")

    def test_attack_request_bags_leave_out_curated_benign_values(self):
        # Row 0: a value of curated benign traffic (a session header). Row 1: the injected value.
        # Row 2: a value benign only in uncurated traffic (live): still a candidate.
        lab = {"id": "b", "label": "benign", "source": "lab", "group": "g", "payload_fields": None,
               "fields": [_field(0, 1, "v0")]}
        live = {"id": "l", "label": "benign", "source": "live", "group": "h", "payload_fields": None,
                "fields": [_field(2, 1, "v2")]}
        req = {"id": "r", "label": "sqli", "source": "payloads", "group": "p", "payload_fields": None,
               "fields": [_field(0, 1, "v0"), _field(1, 1, "v1"), _field(2, 1, "v2"), _field(1, 1, "v1")]}
        crawl = {"id": "c", "label": "sqli", "source": "payloads", "group": "p", "payload_fields": None,
                 "fields": [_field(0, 1, "v0")]}
        _table, labels, report, bags = _load([lab, live, req, crawl], 3, bags=True)
        self.assertEqual(labels.tolist(), [data.BENIGN, -1, data.BENIGN])  # no window label from requests
        self.assertEqual([(r.tolist(), c, k) for r, c, k in bags],
                         [([1, 2], data.CLASS_ID["sqli"], ["header:accept", "header:accept"])])
        self.assertEqual(report["attack_requests_skipped"], 2)
        self.assertEqual(report["attack_requests_bagged"], 1)
        self.assertEqual(report["attack_requests_no_candidates"], 1)
        self.assertEqual(report["bag_rows"], 2)

    def test_engine_rows_apply_the_budget_in_field_order(self):
        fields = [_field(0, 2), _field(5, 0), _field(0, 2), _field(2, 3)]
        self.assertEqual(data.engine_rows(fields), [0, 1, 2, 3, 4])
        self.assertEqual(data.engine_rows(fields, max_windows=3), [0, 1, 2])

    def test_bag_loss_trains_only_the_most_attack_like_candidate(self):
        import torch

        # Two bags of three candidates; the second bag's third slot is padding.
        logits = torch.tensor([[[3.0, 0, 0, 0], [0, 2.0, 0, 0], [1.0, 0, 0, 0]],
                               [[0, 0, 1.0, 0], [2.0, 0, 0, 0], [0, 0, 0, 9.0]]], requires_grad=True)
        mask = torch.tensor([[True, True, True], [True, True, False]])
        y = torch.tensor([1, 2])
        loss = train.bag_loss(logits, mask, y, torch)
        want = torch.nn.functional.cross_entropy(torch.stack([logits[0, 1], logits[1, 0]]), y)
        self.assertAlmostEqual(float(loss), float(want), places=6)
        loss.backward()
        touched = (logits.grad.abs().sum(dim=2) > 0).tolist()
        self.assertEqual(touched, [[False, True, False], [True, False, False]])

    def test_load_refuses_test_sources_outside_evaluate(self):
        recs = [{"id": "t", "label": "benign", "source": "held-out", "group": "g", "payload_fields": None,
                 "fields": [_field(0, 1)]}]
        with self.assertRaises(data.LeakageError):
            _load(recs, 1)
        _table, labels, _report = _load(recs, 1, allow_test=True)
        self.assertEqual(labels.tolist(), [data.BENIGN])

    def test_graph_matches_pytorch(self):
        # The hand-written ONNX graph against PyTorch on random weights and batch statistics.
        import numpy as np

        torch.manual_seed(0)
        net = M.torch_model()
        for m in net.modules():
            if isinstance(m, torch.nn.BatchNorm1d):
                m.running_mean.uniform_(-0.5, 0.5)
                m.running_var.uniform_(0.5, 2.0)
                m.weight.data.uniform_(0.5, 1.5)
                m.bias.data.uniform_(-0.2, 0.2)
        net.eval()
        rng = np.random.default_rng(1)
        tokens = np.full((64, M.SEQUENCE), M.PADDING, np.int64)
        for i in range(64):
            n = int(rng.integers(1, M.SEQUENCE))
            tokens[i, 0] = 256 + rng.integers(0, 14)
            tokens[i, 1:1 + n] = rng.integers(0, 256, n)
        with torch.no_grad():
            ref = net(torch.from_numpy(tokens)).numpy()
        w = M.folded_weights(net.state_dict())
        for quantised, tolerance in ((False, 1e-5), (True, 5e-3)):
            s = onnxruntime.InferenceSession(M.onnx_model(w, quantised=quantised).SerializeToString(),
                                             providers=["CPUExecutionProvider"])
            got = s.run(["probabilities"], {"tokens": tokens})[0]
            self.assertLess(float(np.abs(got - ref).max()), tolerance, f"quantised={quantised}")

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
        self.assertEqual(s[0], 0.0)  # a partial request is not a block: its score stays its scored windows'
        _t, det, _nb, _na = export.detection_at_medium_block(
            np.array([0.0, 0.0]), partial, np.array([data.CLASS_ID["sqli"], 0]), np.array([True, True]))
        self.assertEqual(det, 0.0)

    def test_quantise_roundtrip(self):
        import numpy as np

        w = np.random.default_rng(0).normal(size=(16, 8)).astype(np.float32)
        q, scale = M.quantise(w, 0)
        self.assertEqual(q.dtype, np.int8)
        self.assertLessEqual(np.abs(q.astype(np.float32) * scale[:, None] - w).max(), scale.max() / 2 + 1e-7)


if __name__ == "__main__":
    unittest.main()
