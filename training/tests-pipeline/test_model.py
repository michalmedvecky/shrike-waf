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
import unittest.mock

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

import numpy as np  # noqa: E402
import shrike_core  # noqa: E402
from shrike_training import bundle, bundlecheck, cli, data, export, labels, records, replay, train  # noqa: E402
from shrike_training import model as M  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import StageError, sha256_file  # noqa: E402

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


def transfer_split_of(directory, work, ingested, label="benign", part="lab", modulus=10):
    """transfer_split.py's output for copies of ingested lab records, as an open-appsec transfer part.

    Each copy's path moves under /transfer, so the reference split (work's) does not drop it as a known key.
    The real manifest lists the transfer sources; the floor is 1 here.
    """
    sys.path.insert(0, str(HERE.parent / "scripts"))
    import transfer_split

    copies = []
    for r in ingested:
        method, target, headers, body, state = records.request_parts(r)
        rec = records.request_record(id=r["id"].replace("benign-lab/", "openappsec-legitimate/", 1),
                                     source="openappsec-legitimate", licence="Apache-2.0", label="benign",
                                     group=r["group"], method=method, target=b"/transfer" + target, headers=headers,
                                     body=body, body_state=state)
        copies.append(rec | {"label": label})
    records.write_jsonl_gz(directory / "in.jsonl.gz", copies)
    with contextlib.redirect_stdout(io.StringIO()):
        transfer_split.build(directory / "split", work, [(part, directory / "in.jsonl.gz", "group")], floor=1,
                             modulus=modulus,
                             manifest=Manifest())
    return directory / "split"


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
        # Issue #124: every threshold more than the margin above the benign scores below its fitted value,
        # raised by at most the margin, and reported.
        self.assertEqual(rep["tie_margin"], data.TIE_MARGIN)
        scores = [json.loads(x)["score"] for x in (self.work / "calibrate" / "scores.jsonl").read_text().splitlines()]
        for sens, pair in rep["how"].items():
            for kind, h in pair.items():
                t, x = rep["thresholds"][sens][kind], h["ties"]
                self.assertGreaterEqual(t, x["fitted"])
                self.assertLessEqual(x["raised_by"], data.TIE_MARGIN + 1e-12)
                if not x["margin_reduced"]:
                    self.assertFalse(any(s < x["fitted"] and s + data.TIE_MARGIN >= t for s in scores), (sens, kind))
                    if x["margin_below"] is not None:
                        self.assertGreater(x["margin_below"], data.TIE_MARGIN)
        ev = self.stage("evaluate")["report"]["calibration_ties"]
        self.assertEqual(ev["tie_margin"], data.TIE_MARGIN)
        self.assertEqual(ev["thresholds"]["medium"]["block"]["threshold"], rep["thresholds"]["medium"]["block"])
        self.assertEqual(len(ev["warnings"]), sum(h["ties"]["margin_reduced"] for p in rep["how"].values()
                                                  for h in p.values()))
        self.assertIn("## Threshold margins", (self.work / "evaluate" / "report.md").read_text())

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
        # Benign canaries (issue #125): every tz name in every place, reported, never a gate.
        from shrike_training import canaries

        c = rep["sets"]["benign_canaries"]
        self.assertEqual(c["values"], len(canaries.timezones()))
        self.assertEqual(c["requests"], c["values"] * len(canaries.PLACES))
        self.assertEqual(sum(v["requests"] for v in c["per_place"].values()), c["requests"])
        measured = [v for v in c["per_place"].values() if v["measured"]]
        self.assertEqual(sum(v["requests"] for v in measured), c["measured_requests"])
        self.assertEqual(sum(v["blocked"] for v in measured), c["blocked"])
        for v in c["per_place"].values():
            # A place whose baseline is detected or blocked measures nothing about the value.
            self.assertEqual(v["measured"], not (v["baseline_blocked"] or v["baseline_detected"]))
            self.assertEqual(v["blocked"] is None, not v["measured"])
        self.assertLessEqual(c["blocked"], c["detected"])  # detect <= block
        self.assertLessEqual(len(c["blocked_values"]), c["blocked"])
        self.assertEqual(any(w.startswith("Benign canaries not measured") for w in rep["weaknesses"]),
                         c["measured_requests"] < c["requests"])
        self.assertNotIn("canar", " ".join(g["gate"].lower() for g in rep["gates"]))
        self.assertIn("## Benign canaries", (self.work / "evaluate" / "report.md").read_text())
        self.assertEqual(any(w.startswith("Benign canaries:") for w in rep["weaknesses"]), c["blocked"] > 0)
        # Referer and traversal probes (probes.py): reported, never gates.
        from shrike_training import probes

        r, tr = rep["sets"]["referer_probes"], rep["sets"]["traversal_probes"]
        self.assertEqual(r["values"], len(probes.REFERER_HOSTS) * len(probes.REFERER_PAGES))
        self.assertEqual(r["requests"], r["values"] * len(probes.REFERER_PLACES))
        self.assertEqual(tr["requests"], len(probes.TRAVERSAL_TARGETS) * len(probes.TRAVERSAL_PLACES))
        for pr in (r, tr):
            measured = [v for v in pr["per_place"].values() if v["measured"]]
            self.assertEqual(sum(v["requests"] for v in measured), pr["measured_requests"])
            self.assertEqual(sum(v["blocked"] for v in measured), pr["blocked"])
            self.assertLessEqual(pr["blocked"], pr["detected"])
        self.assertEqual(len(tr["not_blocked_values"]) > 0, tr["measured_requests"] > tr["blocked"])
        self.assertEqual(any(w.startswith("Referer probes:") for w in rep["weaknesses"]), r["blocked"] > 0)
        self.assertEqual(any(w.startswith("Traversal probes:") for w in rep["weaknesses"]),
                         tr["measured_requests"] > tr["blocked"])
        self.assertNotIn("probe", " ".join(g["gate"].lower() for g in rep["gates"]))
        md = (self.work / "evaluate" / "report.md").read_text()
        self.assertIn("## Referer probes", md)
        self.assertIn("## Absolute-path traversal probes", md)
        # A probe request carries its value where it says (header or form) and the baseline does not.
        reqs, bases = probes.referer_probes()
        for value, place, req in reqs[:4]:
            fields, _p = shrike_core.normalise(*records.request_parts({"request": req}))
            kinds = {(k, d) for k, _n, _r, d in fields}
            self.assertIn(("header" if place == "header" else "form", value.encode()), kinds)
        fields, _p = shrike_core.normalise(*records.request_parts({"request": dict(bases)["header"]}))
        self.assertFalse([f for f in fields if f[0] == "header" and f[1].lower() == b"referer"])
        # Benign mass near each threshold, and common Accept values (issue #140): reports, never gates.
        from shrike_training import evaluate

        nt = rep["sets"]["near_thresholds"]
        cal = self.stage("calibrate")["report"]
        self.assertEqual(nt["margin"], cal["tie_margin"])
        self.assertEqual(set(nt["thresholds"]), {f"{s} {k}" for s in cal["thresholds"] for k in ("detect", "block")})
        for key, e in nt["thresholds"].items():
            self.assertEqual(e["calibration"]["requests"] <= cal["benign_requests"], True)
            self.assertLessEqual(e["benign_test"]["largest_tie"], e["benign_test"]["requests"])
        self.assertEqual(any(w.startswith("Benign scores near a threshold") for w in rep["weaknesses"]),
                         bool(nt["flagged"]))
        av = rep["sets"]["accept_values"]
        self.assertEqual(set(av["values"]), set(probes.ACCEPT_VALUES))
        for v, x in av["values"].items():
            self.assertEqual(v in av["near_detect"],
                             x["score"] >= rep["thresholds"]["detect"] - av["margin"] - evaluate.NEAR_THRESHOLD_TOLERANCE)
        self.assertEqual(any(w.startswith("Common Accept values") for w in rep["weaknesses"]), bool(av["near_detect"]))
        self.assertIn("## Benign scores near a threshold", md)
        self.assertIn("## Common Accept values", md)
        self.assertNotIn("accept", " ".join(g["gate"].lower() for g in rep["gates"]))
        fields, _p = shrike_core.normalise(*records.request_parts({"request": probes.accept_request("*/*")}))
        self.assertIn(("header", b"accept", b"*/*"), {(k, n.lower(), d) for k, n, _r, d in fields})

    def test_no_training_or_validation_record_holds_a_canary(self):
        # Issue #125: the canaries measure only while no train or validation value holds one.
        from shrike_training import canaries

        names = [n.encode() for n in canaries.timezones()]
        files = [self.work / "split" / "train.jsonl.gz", self.work / "split" / "validation.jsonl.gz",
                 self.work / "augment" / "train.jsonl.gz"]
        for path in files:
            for rec in records.read_jsonl_gz(path):
                for f in rec["fields"]:
                    value = records.get_bytes(f, "decoded")
                    if b"/" in value:
                        self.assertFalse([n for n in names if n in value], (path.name, rec["id"]))

    def test_no_training_or_validation_record_holds_a_referer_probe_host(self):
        # The referer probes (probes.py) measure transfer only while no train or validation value holds a probe
        # host; the hard negatives use reserved top-level domains only.
        from shrike_training import hardneg, probes

        hosts = [h.encode() for h in probes.REFERER_HOSTS]
        self.assertFalse({h.rsplit(".", 1)[1] for h in probes.REFERER_HOSTS} & set(hardneg.RESERVED_TLDS))
        files = [self.work / "split" / "train.jsonl.gz", self.work / "split" / "validation.jsonl.gz",
                 self.work / "augment" / "train.jsonl.gz"]
        for path in files:
            for rec in records.read_jsonl_gz(path):
                for f in rec["fields"]:
                    value = records.get_bytes(f, "decoded").lower()
                    self.assertFalse([h for h in hosts if h in value], (path.name, rec["id"]))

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

    def test_card_holds_every_probe_outcome(self):
        # The weaknesses go into the model card. Whatever the probes and canaries return, the card must still
        # pass C6: the general 0.5.0 run left only `/root/.ssh/id_rsa` unblocked, and naming it failed the
        # bundle. So each value is tried alone as the outcome, and all of them together.
        import copy

        from shrike_training import canaries, evaluate, probes

        base = self.stage("evaluate")["report"]["sets"]
        good = "# x 1.0.0\n\n" + "\n\n".join(h + "\n\ntext" for h in bundle.CARD_HEADINGS) + "\n"
        cases = [("benign_canaries", "blocked_values", v) for v in canaries.timezones()]
        cases += [("referer_probes", "blocked_values", v) for v in probes.referer_values()]
        cases += [("traversal_probes", "not_blocked_values", v) for v in probes.TRAVERSAL_TARGETS]
        groups = [[c] for c in cases] + [cases]
        for group in groups:
            sets = copy.deepcopy(base)
            for name, key, _v in group:
                pr = sets[name]
                pr["measured_requests"] = pr["requests"]
                pr["blocked"] = pr["requests"] - 1 if key == "not_blocked_values" else 1
                pr[key] = []
            for name, key, v in group:
                sets[name][key].append(v)
            weak = evaluate._weaknesses(sets)
            for name, key, v in group:
                prefix = {"benign_canaries": "Benign canaries:", "referer_probes": "Referer probes:",
                          "traversal_probes": "Traversal probes:"}[name]
                self.assertTrue(any(w.startswith(prefix) for w in weak), (name, v))
            card = good + "".join(f"- {w}\n" for w in weak)
            self.assertEqual(bundle.card_errors(card, host="buildhost"), [], group[:3])
        # Common Accept values near detect, and a flagged benign mass near a threshold (issue #140).
        for near in [[v] for v in probes.ACCEPT_VALUES] + [list(probes.ACCEPT_VALUES)]:
            sets = copy.deepcopy(base)
            sets["accept_values"]["near_detect"] = near
            sets["accept_values"]["values"] = {v: {"score": 0.5} for v in probes.ACCEPT_VALUES}
            sets["near_thresholds"]["flagged"] = [{"sensitivity": "medium", "kind": "detect", "set": "benign_test",
                                                   "requests": 2795, "share": 0.1659, "largest_tie": 2795,
                                                   "largest_tie_score": 0.205302}]
            weak = evaluate._weaknesses(sets)
            self.assertTrue(any(w.startswith("Common Accept values") for w in weak))
            self.assertTrue(any(w.startswith("Benign scores near a threshold") for w in weak))
            card = good + "".join(f"- {w}\n" for w in weak)
            self.assertEqual(bundle.card_errors(card, host="buildhost"), [], near[:2])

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

    def test_sqrt_benign_weight_trains_and_is_recorded(self):
        # Issue #275: --benign-weight sqrt (arm W1) is an experiment; the default stays uniform and is recorded.
        self.assertEqual(self.stage("train")["report"]["hyperparameters"]["benign_weight"], "uniform")
        self.assertNotIn("benign_weights", self.stage("train")["report"]["train_data"])
        other = self.tmp / "sqrt-weight"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify", "calibrate",
                                                                          "evaluate", "bundle"))
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs", EPOCHS,
                             "--device", "cpu", "--benign-weight", "sqrt"])
        self.assertEqual(code, 0)
        rep = json.loads((other / "train" / "stage.json").read_text())["report"]
        self.assertEqual(rep["hyperparameters"]["benign_weight"], "sqrt")
        self.assertEqual(rep["class_shares"], self.stage("train")["report"]["class_shares"])  # shares unchanged
        w = rep["train_data"]["benign_weights"]
        self.assertEqual(w["rows"], rep["train_data"]["rows_per_class"]["benign"])
        self.assertGreaterEqual(w["weight_min"], 1.0)  # sqrt of at least one use
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--benign-weight", "cube"])

    def test_width_trains_exports_and_is_recorded(self):
        # Issue #291: --width (channels and hidden units) is an experiment; the default stays the spec 9.2
        # baseline. A smaller model is recorded in config.json and the report, exports and passes export's checks.
        self.assertEqual(self.stage("train")["report"]["architecture"], M.config())
        other = self.tmp / "width-96"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify", "calibrate",
                                                                          "evaluate", "bundle"))
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs", EPOCHS,
                             "--device", "cpu", "--width", "96"])
            self.assertEqual(code, 0)
            code = cli.main(["export", "--manifest", str(self.manifest_path), "--work", str(other)])
            self.assertEqual(code, 0)
        rep = json.loads((other / "train" / "stage.json").read_text())["report"]
        self.assertEqual(rep["architecture"], M.config(96))
        self.assertEqual((rep["architecture"]["channels"], rep["architecture"]["hidden"]), (96, 96))
        self.assertLess(rep["parameters"], self.stage("train")["report"]["parameters"])
        self.assertEqual(json.loads((other / "train" / "config.json").read_text()), M.config(96))
        exported = json.loads((other / "export" / "stage.json").read_text())["report"]["parameters"]
        self.assertEqual(M.count_parameters(train.load_weights(other)), exported)  # folded: no batch-norm terms
        self.assertLess(exported, self.stage("export")["report"]["parameters"])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--width", "100"])

    def test_soft_targets(self):
        # Issue #291: teacher_targets.py scores every training row with a teacher graph; train --soft-targets mixes
        # them into the window loss. Weight 0 trains exactly as without them; another table is refused.
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import teacher_targets

        targets = self.tmp / "teacher.npz"
        with contextlib.redirect_stdout(io.StringIO()):
            summary = teacher_targets.build(self.manifest, self.work, targets, [self.work] * 3)
        table = data.read_table(data.records_path_table(self.work / "augment" / "train.jsonl.gz"), M.SEQUENCE)
        with np.load(targets) as z:
            probs = z["probabilities"]
            self.assertEqual(str(z["table_sha256"]), summary["table_sha256"])
            self.assertEqual(len(z["members"]), 3)
        self.assertEqual(probs.shape, (len(table), len(M.CLASSES)))
        self.assertEqual(summary["out_sha256"], sha256_file(targets))
        # The median of three copies of one member is that member.
        one = bundlecheck.session((self.work / "export" / "model.onnx").read_bytes())
        ref = one.run(["probabilities"], {"tokens": table[:64].astype(np.int64)})[0]
        self.assertLess(float(np.abs(probs[:64] - ref).max()), 1e-5)
        with self.assertRaises(SystemExit):
            teacher_targets.build(self.manifest, self.work, self.tmp / "even.npz", [self.work] * 2)

        def train_copy(name, *flags):
            other = self.tmp / name
            shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify", "calibrate",
                                                                              "evaluate", "bundle"))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs",
                                 EPOCHS, "--device", "cpu", *flags])
            return code, other

        code, zero = train_copy("soft-0", "--soft-targets", str(targets), "--soft-weight", "0")
        self.assertEqual(code, 0)
        a, b = dict(np.load(self.work / "train" / "weights.npz")), dict(np.load(zero / "train" / "weights.npz"))
        for k in a:
            self.assertTrue((a[k] == b[k]).all(), k)
        code, half = train_copy("soft-half", "--soft-targets", str(targets))
        self.assertEqual(code, 0)
        doc = json.loads((half / "train" / "stage.json").read_text())
        self.assertEqual(doc["report"]["hyperparameters"]["soft_weight"], 0.5)
        self.assertEqual(doc["report"]["train_data"]["soft_targets"]["sha256"], sha256_file(targets))
        self.assertEqual(doc["inputs"]["soft_targets"], sha256_file(targets))
        self.assertNotIn("soft_weight", self.stage("train")["report"]["hyperparameters"])
        c = dict(np.load(half / "train" / "weights.npz"))
        self.assertFalse(all((a[k] == c[k]).all() for k in a))

        other_table = self.tmp / "other-table.npz"
        with np.load(targets) as z:
            np.savez(other_table, probabilities=z["probabilities"], table_sha256=np.array("0" * 64),
                     members=z["members"], combine=z["combine"])
        self.assertEqual(train_copy("soft-other", "--soft-targets", str(other_table))[0], 1)
        self.assertEqual(train_copy("soft-noweight", "--soft-weight", "0.5")[0], 1)

    def test_transfer_tables_and_targets(self):
        # Issue #296: a transfer table is tokenised exactly as the training table was, and teacher_targets.py
        # --table scores it with the same teacher.
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import teacher_targets
        import transfer_tables
        from shrike_training import windows

        ingested = list(records.read_jsonl_gz(self.work / "ingest" / "benign-lab.jsonl.gz"))[:40]
        split_dir = transfer_split_of(self.tmp / "transfer-in", self.work, ingested)
        src, held = split_dir / "lab.jsonl.gz", split_dir / "lab-held.jsonl.gz"
        n_kept = sum(1 for _ in records.read_jsonl_gz(src))
        out = self.tmp / "transfer-tables"
        with contextlib.redirect_stdout(io.StringIO()):
            rep = transfer_tables.build(out, self.work, [src, held])
        aug = self.stage("augment")
        self.assertEqual(rep["shrike_core"], aug["report"]["shrike_core"])
        f = rep["files"]["lab.jsonl.gz"]
        self.assertEqual(f["records"], n_kept)
        self.assertEqual((f["part"], f["role"]), ("lab", "kept"))
        self.assertEqual(rep["files"]["lab-held.jsonl.gz"]["role"], "held")
        self.assertEqual(f["transfer_json_sha256"], sha256_file(split_dir / "transfer.json"))
        self.assertEqual(f["table_sha256"], sha256_file(out / "lab.tokens.gz"))
        self.assertEqual(f["records_sha256"], sha256_file(out / "lab.jsonl.gz"))
        self.assertEqual(json.loads((out / "tables.json").read_text()), rep)
        self.assertEqual(windows.check_file(out / "lab.jsonl.gz"), [])
        # Same fields and same token rows as the extract stage gave these requests.
        mine = data.read_table(out / "lab.tokens.gz", M.SEQUENCE)
        ext = data.read_table(self.work / "extract" / "benign-lab.tokens.gz", M.SEQUENCE)
        theirs = {r["id"]: r for r in records.read_jsonl_gz(self.work / "extract" / "benign-lab.jsonl.gz")}
        compared = 0
        for rec in records.read_jsonl_gz(out / "lab.jsonl.gz"):
            other = theirs.get(rec["id"].replace("openappsec-legitimate/", "benign-lab/", 1))
            if other is None:
                continue  # a duplicate that extract dropped
            # The transfer copy differs only in its path (moved under /transfer, so V3's split does not drop it).
            mine_f, their_f = windows.fields_of_record(rec), windows.fields_of_record(other)
            self.assertEqual(mine_f[0], ("path", b"", b"/transfer" + their_f[0][2]))
            self.assertEqual(mine_f[1:], their_f[1:])
            for g, h in list(zip(rec["fields"], other["fields"]))[1:]:
                (a, n), (b, m) = g["windows"], h["windows"]
                self.assertEqual(n, m)
                self.assertTrue((mine[a:a + n] == ext[b:b + m]).all())
            compared += 1
        self.assertGreater(compared, 5)

        targets = self.tmp / "transfer-teacher.npz"
        with contextlib.redirect_stdout(io.StringIO()):
            summary = teacher_targets.build(self.manifest, self.work, targets, [self.work] * 3,
                                            table=out / "lab.jsonl.gz")
        with np.load(targets) as z:
            probs = z["probabilities"]
            self.assertEqual(str(z["table_sha256"]), f["table_sha256"])
            self.assertEqual(str(z["table"]), "lab.tokens.gz")
        self.assertEqual(probs.shape, (len(mine), len(M.CLASSES)))
        self.assertEqual(summary["table"], "lab.tokens.gz")
        one = bundlecheck.session((self.work / "export" / "model.onnx").read_bytes())
        ref = one.run(["probabilities"], {"tokens": mine[:64].astype(np.int64)})[0]
        self.assertLess(float(np.abs(probs[:64] - ref).max()), 1e-5)

        # Refusals: a table the report does not list, a table of another augment stage, a module that differs
        # from the reference's, a record that is not a benign request, a non-empty OUT.
        changed = self.tmp / "transfer-changed"
        shutil.copytree(out, changed)
        with open(changed / "lab.tokens.gz", "ab") as fh:
            fh.write(b"\0")
        with self.assertRaises(SystemExit):
            teacher_targets.build(self.manifest, self.work, self.tmp / "t2.npz", [self.work],
                                  table=changed / "lab.jsonl.gz")
        moved = self.tmp / "transfer-other-ref"
        shutil.copytree(out, moved)
        doc = json.loads((moved / "tables.json").read_text())
        doc["reference_augment_sha256"] = "0" * 64
        (moved / "tables.json").write_text(json.dumps(doc))
        with self.assertRaises(SystemExit):
            teacher_targets.build(self.manifest, self.work, self.tmp / "t3.npz", [self.work],
                                  table=moved / "lab.jsonl.gz")
        ref_work = self.tmp / "transfer-ref"
        (ref_work / "augment").mkdir(parents=True)
        doc = json.loads((self.work / "augment" / "stage.json").read_text())
        doc["report"]["shrike_core"]["normaliser_version"] += 1
        (ref_work / "augment" / "stage.json").write_text(json.dumps(doc))
        with self.assertRaisesRegex(transfer_tables.TablesError, "ran with shrike_core"):
            transfer_tables.build(self.tmp / "transfer-bad-module", ref_work, [src])
        # Only files transfer_split.py wrote and listed, unchanged (#299 review S1).
        loose = self.tmp / "transfer-loose" / "lab.jsonl.gz"
        records.write_jsonl_gz(loose, ingested)
        with self.assertRaisesRegex(transfer_tables.TablesError, "transfer.json is missing"):
            transfer_tables.build(self.tmp / "transfer-loose-out", self.work, [loose])
        other_file = split_dir / "other.jsonl.gz"
        records.write_jsonl_gz(other_file, ingested[:1])
        with self.assertRaisesRegex(transfer_tables.TablesError, "does not list other.jsonl.gz"):
            transfer_tables.build(self.tmp / "transfer-unlisted", self.work, [other_file])
        tampered = self.tmp / "transfer-tampered"
        shutil.copytree(split_dir, tampered)
        records.write_jsonl_gz(tampered / "lab.jsonl.gz", ingested[:2])
        with self.assertRaisesRegex(transfer_tables.TablesError, "does not match its hash"):
            transfer_tables.build(self.tmp / "transfer-tampered-out", self.work, [tampered / "lab.jsonl.gz"])
        attack_dir = transfer_split_of(self.tmp / "transfer-attack-in", self.work, ingested[:20], label="sqli")
        with self.assertRaisesRegex(transfer_tables.TablesError, "not a benign request"):
            transfer_tables.build(self.tmp / "transfer-attack", self.work, [attack_dir / "lab.jsonl.gz"])
        with self.assertRaisesRegex(transfer_tables.TablesError, "not empty"):
            transfer_tables.build(out, self.work, [src])

    def test_train_transfer(self):
        # Issue #296: train --transfer draws extra windows from transfer tables with the teacher's probabilities.
        # Weight 0 trains exactly as without them, the labelled draws never change, a mismatched table is refused.
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import teacher_targets
        import transfer_tables

        ingested = list(records.read_jsonl_gz(self.work / "ingest" / "benign-lab.jsonl.gz"))
        # Modulus 2 so the few fixture groups leave a held-back part too.
        lab_dir = transfer_split_of(self.tmp / "train-transfer-lab", self.work, ingested[:40], part="lab", modulus=2)
        self.assertGreater(json.loads((lab_dir / "transfer.json").read_text())["parts"]["lab"]["held"], 0)
        oa_dir = transfer_split_of(self.tmp / "train-transfer-oa", self.work, ingested[40:80], part="oa")
        tables = self.tmp / "train-transfer-tables"
        with contextlib.redirect_stdout(io.StringIO()):
            transfer_tables.build(tables, self.work, [lab_dir / "lab.jsonl.gz", oa_dir / "oa.jsonl.gz",
                                                      lab_dir / "lab-held.jsonl.gz"])
            for name in ("lab", "oa", "lab-held"):
                teacher_targets.build(self.manifest, self.work, self.tmp / f"tt-{name}.npz", [self.work],
                                      table=tables / f"{name}.jsonl.gz")
            teacher_targets.build(self.manifest, self.work, self.tmp / "tt-train.npz", [self.work])

        def train_copy(name, *flags):
            other = self.tmp / name
            shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify", "calibrate",
                                                                              "evaluate", "bundle"))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs",
                                 EPOCHS, "--device", "cpu", *flags])
            return code, other

        lab = ["--transfer", str(tables / "lab.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-lab.npz")]
        oa = ["--transfer", str(tables / "oa.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-oa.npz")]
        base = self.stage("train")["report"]
        a = dict(np.load(self.work / "train" / "weights.npz"))

        code, zero = train_copy("tr-0", *lab, "--transfer-weight", "0")
        self.assertEqual(code, 0)
        b = dict(np.load(zero / "train" / "weights.npz"))
        for k in a:
            self.assertTrue((a[k] == b[k]).all(), k)
        doc = json.loads((zero / "train" / "stage.json").read_text())
        self.assertEqual(doc["report"]["final"]["loss"], base["final"]["loss"])
        self.assertEqual(doc["report"]["hyperparameters"]["transfer_weight"], 0.0)
        self.assertNotIn("transfer_windows_per_step", doc["report"]["train_data"])

        code, both = train_copy("tr-half", *lab, *oa)
        self.assertEqual(code, 0)
        doc = json.loads((both / "train" / "stage.json").read_text())
        rep = doc["report"]
        self.assertEqual(rep["labelled_draws_sha256"], base["labelled_draws_sha256"])
        self.assertEqual(rep["hyperparameters"]["transfer_weight"], 0.5)
        self.assertAlmostEqual(rep["hyperparameters"]["transfer_share"], 1 / 3)
        per_step = rep["train_data"]["transfer_windows_per_step"]
        self.assertEqual(sum(per_step), int(rep["hyperparameters"]["batch_size"] / 3))
        self.assertLessEqual(max(per_step) - min(per_step), 1)
        self.assertIn("transfer_loss", rep["final"])
        for i, name in enumerate(("lab", "oa")):
            part = rep["train_data"]["transfer"][i]
            self.assertEqual(part["table_sha256"], sha256_file(tables / f"{name}.tokens.gz"))
            self.assertEqual(doc["inputs"][f"transfer/{i}/table"], part["table_sha256"])
            self.assertEqual(doc["inputs"][f"transfer/{i}/targets"], sha256_file(self.tmp / f"tt-{name}.npz"))
        self.assertNotIn("transfer_weight", base["hyperparameters"])
        c = dict(np.load(both / "train" / "weights.npz"))
        self.assertFalse(all((a[k] == c[k]).all() for k in a))
        # The exported graph keeps the architecture: config.json is unchanged.
        self.assertEqual((both / "train" / "config.json").read_text(), (self.work / "train" / "config.json").read_text())

        # Refusals: targets of another table, a table whose tables.json does not list it, unpaired options.
        mismatched = ["--transfer", str(tables / "lab.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-oa.npz")]
        self.assertEqual(train_copy("tr-mismatch", *mismatched)[0], 1)
        training = ["--transfer", str(tables / "lab.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-train.npz")]
        self.assertEqual(train_copy("tr-train-targets", *training)[0], 1)
        changed = self.tmp / "train-transfer-changed"
        shutil.copytree(tables, changed)
        with open(changed / "lab.tokens.gz", "ab") as fh:
            fh.write(b"\0")
        bad = ["--transfer", str(changed / "lab.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-lab.npz")]
        self.assertEqual(train_copy("tr-changed", *bad)[0], 1)
        self.assertEqual(train_copy("tr-unpaired", "--transfer", str(tables / "lab.jsonl.gz"))[0], 1)
        # All targets from one teacher (#300 review S1): members in order and combine must match.
        with np.load(self.tmp / "tt-lab.npz") as z:
            fields = {k: z[k] for k in z.files}
        for what, change in (("members", {"members": np.array([str(self.work), str(self.work)])}),
                             ("combine", {"combine": np.array("mean")})):
            with self.subTest(what):
                np.savez(self.tmp / f"tt-lab-{what}.npz", **(fields | change))
                other = ["--transfer", str(tables / "lab.jsonl.gz"), "--transfer-targets",
                         str(self.tmp / f"tt-lab-{what}.npz")]
                self.assertEqual(train_copy(f"tr-teacher-{what}", *other, *oa)[0], 1)
                self.assertEqual(train_copy(f"tr-soft-{what}", "--soft-targets", str(self.tmp / "tt-train.npz"),
                                            *other)[0], 1)
        code, soft = train_copy("tr-soft", "--soft-targets", str(self.tmp / "tt-train.npz"), *lab, *oa)
        self.assertEqual(code, 0)
        soft_rep = json.loads((soft / "train" / "stage.json").read_text())["report"]
        self.assertEqual(soft_rep["labelled_draws_sha256"], base["labelled_draws_sha256"])
        self.assertEqual(soft_rep["train_data"]["soft_targets"]["members"],
                         soft_rep["train_data"]["transfer"][0]["members"])
        # The held-back part never trains (#299 review S1).
        held = ["--transfer", str(tables / "lab-held.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-lab-held.npz")]
        self.assertEqual(train_copy("tr-held", *held)[0], 1)

        # The transfer loss reads the teacher's probabilities only, never the records' label (benign), or this
        # would be arm B1: targets that put all mass on sqli pull the transfer rows towards sqli.
        import torch
        lab_table = data.read_table(tables / "lab.tokens.gz", M.SEQUENCE)
        sqli = np.zeros((len(lab_table), len(M.CLASSES)), dtype=np.float32)
        sqli[:, data.CLASS_ID["sqli"]] = 1.0
        with np.load(self.tmp / "tt-lab.npz") as z:
            np.savez(self.tmp / "tt-sqli.npz", probabilities=sqli, table_sha256=z["table_sha256"], table=z["table"],
                     members=z["members"], combine=z["combine"])
        forced = ["--transfer", str(tables / "lab.jsonl.gz"), "--transfer-targets", str(self.tmp / "tt-sqli.npz")]
        code, pulled = train_copy("tr-sqli", *forced, "--transfer-weight", "5")
        self.assertEqual(code, 0)

        def sqli_on_transfer(work):
            ck = torch.load(work / "train" / "model.pt", weights_only=True)
            net = M.torch_model(ck["config"])
            net.load_state_dict(ck["state_dict"])
            net.eval()
            with torch.no_grad():
                p = torch.softmax(net.logits(torch.from_numpy(lab_table.astype(np.int64))), dim=1)
            return float(p[:, data.CLASS_ID["sqli"]].mean())

        # Control: the same rows and weight with the teacher's own (benign-leaning) targets.
        code, control = train_copy("tr-teacher-5", *lab, "--transfer-weight", "5")
        self.assertEqual(code, 0)
        pulled_sqli, control_sqli = sqli_on_transfer(pulled), sqli_on_transfer(control)
        self.assertGreater(pulled_sqli, sqli_on_transfer(self.work) + 0.03)
        self.assertGreater(pulled_sqli, control_sqli + 0.03)
        self.assertEqual(train_copy("tr-weight-only", "--transfer-weight", "0.5")[0], 1)

    def test_seed_stability_candidates(self):
        # Issue #226: --keep-epochs changes nothing in training, and each candidate of scripts/stability.py is a
        # WORK the later stages accept.
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import stability
        import torch

        other, ep = self.tmp / "kept", self.tmp / "kept-epochs"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify", "calibrate",
                                                                          "evaluate", "bundle"))
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs",
                             EPOCHS, "--device", "cpu", "--keep-epochs", str(ep)])
        self.assertEqual(code, 0)
        files = sorted(ep.glob("epoch-*.pt"))
        self.assertEqual([f.name for f in files], [f"epoch-{i + 1:02d}.pt" for i in range(int(EPOCHS))])
        a = dict(np.load(self.work / "train" / "weights.npz"))
        last = M.folded_weights(torch.load(files[-1], map_location="cpu", weights_only=False)["state_dict"])
        for k in a:
            self.assertTrue((a[k] == last[k]).all(), k)  # the same weights as a run without --keep-epochs

        common = ["--manifest", str(self.manifest_path), "--device", "cpu"]
        with contextlib.redirect_stdout(io.StringIO()):
            stability.main([*common, "select", str(other), str(ep), str(self.tmp / "sel")])
            stability.main([*common, "swa", str(other), str(ep), str(self.tmp / "swa"), "--last", EPOCHS])
        # No cmdi request in validation gives no metric (NaN): select refuses instead of keeping epoch 1 silently.
        nan = unittest.mock.patch.object(stability, "validation_metric", return_value=(float("nan"), 0.5, {}))
        with nan, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            stability.main([*common, "select", str(other), str(ep), str(self.tmp / "sel-nan")])
        self.assertIn("no validation cmdi detection", str(ctx.exception))
        sel = json.loads((self.tmp / "sel" / "train" / "stage.json").read_text())["report"]["candidate"]
        self.assertEqual(sel["kind"], "select")
        self.assertEqual(len(sel["epochs"]), int(EPOCHS))
        self.assertEqual(sel["epoch"], max(e["epoch"] for e in sel["epochs"]
                                           if e["cmdi"] == max(x["cmdi"] for x in sel["epochs"])))
        chosen = M.folded_weights(torch.load(files[sel["epoch"] - 1], map_location="cpu",
                                             weights_only=False)["state_dict"])
        got = dict(np.load(self.tmp / "sel" / "train" / "weights.npz"))
        for k in got:
            self.assertTrue((got[k] == chosen[k]).all(), k)
        swa = json.loads((self.tmp / "swa" / "train" / "stage.json").read_text())["report"]["candidate"]
        self.assertEqual(swa["epochs"], list(range(1, int(EPOCHS) + 1)))
        for name in ("sel", "swa"):
            export.run(self.manifest, self.tmp / name, log=lambda *_: None)  # reproduces check.npz

        # An ensemble of a model with itself scores as the model, in one graph the engine accepts.
        with contextlib.redirect_stdout(io.StringIO()):
            stability.main([*common, "ensemble", str(self.tmp / "ens"), str(self.work), str(self.work)])
        rep = json.loads((self.tmp / "ens" / "export" / "stage.json").read_text())["report"]
        self.assertEqual(rep["parameters"], 2 * self.stage("export")["report"]["parameters"])
        both = (self.tmp / "ens" / "export" / "model.onnx").read_bytes()
        bundlecheck.check_model_proto(both)
        bundlecheck.check_session_io(both)
        x = np.load(self.work / "train" / "check.npz")["tokens"]
        np.testing.assert_allclose(export.window_scores(both, x),
                                   export.window_scores((self.work / "export" / "model.onnx").read_bytes(), x),
                                   atol=1e-6)
        # Its quantisation loss is measured as export measures it; a model with itself loses what the model loses.
        self.assertAlmostEqual(rep["quantisation"]["loss"], self.stage("export")["report"]["quantisation"]["loss"],
                               places=6)
        with contextlib.redirect_stdout(io.StringIO()):
            for st in ("calibrate", "evaluate"):
                self.assertEqual(cli.main([st, "--manifest", str(self.manifest_path), "--work",
                                           str(self.tmp / "ens"), "--workers", "2"]), 0, st)

        # An ensemble of two different models is the mean of the two, each wired to its own weights (a
        # self-ensemble cannot show cross-wiring).
        with contextlib.redirect_stdout(io.StringIO()):
            stability.main([*common, "ensemble", str(self.tmp / "ens2"), str(self.tmp / "sel"), str(self.tmp / "swa")])
        members = [export.window_scores((self.tmp / n / "export" / "model.onnx").read_bytes(), x)
                   for n in ("sel", "swa")]
        self.assertGreater(np.abs(members[0] - members[1]).max(), 1e-4)
        np.testing.assert_allclose(export.window_scores((self.tmp / "ens2" / "export" / "model.onnx").read_bytes(), x),
                                   (members[0] + members[1]) / 2, atol=1e-6)

        # Issue #284: a median ensemble of three different models. A window's score (1 - benign, C6) is the median
        # of the members' scores; the attack classes share the rest as the members' mean does, so a row sums to 1
        # and the engine's attack class (the largest attack probability) is the mean's. One graph the engine
        # accepts, with its golden vectors, and calibrate and evaluate run on it.
        import onnxruntime as ort

        def probs(path):
            sess = ort.InferenceSession(path.read_bytes())
            return sess.run(None, {sess.get_inputs()[0].name: x.astype(np.int64)})[0]

        three = [self.tmp / n for n in ("sel", "swa")] + [self.work]
        with contextlib.redirect_stdout(io.StringIO()):
            stability.main([*common, "ensemble", str(self.tmp / "med"), *map(str, three), "--combine", "median"])
        med = self.tmp / "med" / "export"
        rep = json.loads((med / "stage.json").read_text())["report"]
        self.assertEqual(rep["candidate"]["combine"], "median")
        self.assertTrue(rep["golden_check"]["passed"])
        model = (med / "model.onnx").read_bytes()
        bundlecheck.check_model_proto(model)
        bundlecheck.check_session_io(model)
        scores = np.stack([export.window_scores((b / "export" / "model.onnx").read_bytes(), x) for b in three], 1)
        self.assertGreater((np.ptp(scores, 1) > 1e-4).mean(), 0.5)  # the members disagree, so the median is tested
        np.testing.assert_allclose(export.window_scores(model, x), np.median(scores, 1), atol=1e-6)
        p = probs(med / "model.onnx")
        mean = np.mean([probs(b / "export" / "model.onnx") for b in three], 0)
        self.assertEqual(p.shape, mean.shape)
        np.testing.assert_allclose(p.sum(1), 1.0, atol=1e-5)
        self.assertTrue((p >= 0).all())
        np.testing.assert_array_equal(p[:, 1:].argmax(1), mean[:, 1:].argmax(1))
        # Rows stay independent: one row alone scores as it does in the batch.
        np.testing.assert_allclose(export.window_scores(model, x[:1]), export.window_scores(model, x)[:1], atol=1e-6)
        with contextlib.redirect_stdout(io.StringIO()):
            for st in ("calibrate", "evaluate"):
                self.assertEqual(cli.main([st, "--manifest", str(self.manifest_path), "--work",
                                           str(self.tmp / "med"), "--workers", "2"]), 0, st)
        # An even number of members has no single median: refused.
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            stability.main([*common, "ensemble", str(self.tmp / "med2"), str(self.work), str(self.work),
                            "--combine", "median"])
        self.assertIn("odd number of members", str(ctx.exception))
        self.assertFalse((self.tmp / "med2").exists())

    def test_ensemble_members_must_share_data(self):
        # The ensemble is measured on the first BASE's data: a member with another split, augment or network shape
        # (for example another token layout) is refused.
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import stability

        bases = []
        for i in range(3):
            b = self.tmp / f"member-{i}"
            for rel in stability.SHARED:
                (b / rel).parent.mkdir(parents=True, exist_ok=True)
                (b / rel).write_text(rel)
            bases.append(b)
        self.assertEqual(stability.unshared(bases), [])
        for rel in stability.SHARED:
            (bases[2] / rel).write_text("other")
            self.assertEqual(stability.unshared(bases), [f"{bases[2]}: {rel}"])
            (bases[2] / rel).write_text(rel)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            other = self.tmp / "other-shape"
            shutil.copytree(self.work, other)
            cfg = json.loads((other / "train" / "config.json").read_text())
            (other / "train" / "config.json").write_text(json.dumps(dict(cfg, sequence=290)))
            stability.main(["--manifest", str(self.manifest_path), "--device", "cpu", "ensemble",
                            str(self.tmp / "mixed"), str(self.work), str(other)])
        self.assertIn("train/config.json", str(ctx.exception))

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
        import numpy as np

        vectors = (self.work / "export" / "vectors.jsonl").read_bytes()
        parsed = bundlecheck.parse_vectors(vectors)
        recs = [json.loads(line) for line in vectors.splitlines()]
        kinds = list(shrike_core.LOCATION_KINDS)
        self.assertEqual(export.coverage_errors(recs, kinds, shrike_core.PREFILTER_VERSION), [])
        model = (self.work / "export" / "model.onnx").read_bytes()
        # 1. The vectors are ONNX Runtime's own output, one window per call (C6, "What the export stage
        # writes"): recomputing them the same way on this machine gives the same numbers (float32 printed
        # in shortest round-trip form, so within float32 rounding).
        s = bundlecheck.session(model)
        rows, expected, where = [], [], []
        for v in parsed:
            if not v["windows"]:
                continue
            for w, seq in enumerate(shrike_core.tokens(v["kind"], v["value"])):
                rows.append(seq)
                expected.append(v["windows"][w])
                where.append((v["id"], w, len(seq)))
        rows, expected = np.array(rows, dtype=np.int64), np.array(expected)
        single = np.array([s.run(["probabilities"], {"tokens": r[None]})[0][0] for r in rows], dtype=np.float64)
        self.assertLessEqual(float(np.abs(single - expected).max()), 1e-6)
        # 2. The C6 check itself, on the session the engine builds: batches of 32 windows, records mixed,
        # within its 0.02 tolerance (bundlecheck.golden raises past it).
        worst = bundlecheck.golden(model, parsed)
        batched = np.concatenate([s.run(["probabilities"], {"tokens": rows[i:i + bundlecheck.GOLDEN_BATCH]})[0]
                                  for i in range(0, len(rows), bundlecheck.GOLDEN_BATCH)]).astype(np.float64)
        drift = np.abs(batched - single).max(axis=1)
        # 3. A row never depends on its batch (C6, "The model"). The engine's session keeps activations
        # float (bundlecheck.SESSION_CONFIG: `MatMulNBits` at accuracy level 1, issues #137 and #210), so
        # batched and one-window results differ by float rounding only, on every CPU.
        # 4. ONNX Runtime's default for that fused kernel (accuracy level 4) quantises activations to int8,
        # with code that differs by CPU class: 1.5e-4 batched against one window on x86-64 with AVX2 only.
        # Measured here for the record, with a ceiling: if it grew past 2e-3 (6.5e-4 to 8.5e-4 on the CPUs
        # seen so far), the Tiny model would no longer show what the setting is for.
        q = bundlecheck.session(model, config=_with_int8_activations(bundlecheck.SESSION_CONFIG))
        q_single = np.array([q.run(["probabilities"], {"tokens": r[None]})[0][0] for r in rows], dtype=np.float64)
        int8_error = float(np.abs(q_single - single).max())
        i = int(drift.argmax())
        note = (f"batched against one-window drift {drift[i]:.3g} at vector {where[i][0]!r} window {where[i][1]} "
                f"({where[i][2]} tokens, batch row {i % bundlecheck.GOLDEN_BATCH}); golden worst {worst:.3g}; "
                f"int8 activations against the engine's float {int8_error:.3g}; cpu {export.cpu_flags()}")
        print(f"golden check: {note}")
        # 1e-6 holds for the Tiny model (about 6e-8); it is not a bound for real bundles: the full-size
        # general 0.6.0 reaches 1.5e-6 batched against one window on ARM64. C6's 0.02 is the bundle bound.
        self.assertLessEqual(max(worst, float(drift.max())), 1e-6, note)
        self.assertLessEqual(int8_error, 2e-3, note)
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

    def test_verify_vectors_needs_only_export_and_stage_files(self):
        slim = self.tmp / "slim"
        shutil.copytree(self.work / "export", slim / "export")
        for stage in ("split", "train"):
            (slim / stage).mkdir(parents=True)
            shutil.copy(self.work / stage / "stage.json", slim / stage / "stage.json")
        rep = export.verify_run(self.manifest, slim)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["export_stage_sha256"], sha256_file(self.work / "export" / "stage.json"))
        # A split stage.json other than the one export recorded is refused.
        doc = json.loads((slim / "split" / "stage.json").read_text())
        doc["report"]["tampered"] = True
        (slim / "split" / "stage.json").write_text(json.dumps(doc))
        with self.assertRaises(StageError):
            export.verify_run(self.manifest, slim)

    def test_export_refuses_a_stale_train(self):
        other = self.tmp / "stale"
        shutil.copytree(self.work, other)
        (other / "train" / "weights.npz").write_bytes(b"changed")
        with self.assertRaises(StageError):
            export.run(self.manifest, other, log=lambda *_: None)


def _with_int8_activations(config):
    """The engine's session config with `MatMulNBits` at ONNX Runtime's default accuracy level (4, int8)."""
    key = "session.qdq_matmulnbits_accuracy_level"
    assert (key, "1") in config
    return tuple((k, "4" if k == key else v) for k, v in config)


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
        self.assertEqual(ra["seed"], train.SEED)  # the default, unchanged

    def test_seed_is_an_option_and_recorded(self):
        import numpy as np

        other = self.tmp / "seeded"
        shutil.copytree(self.work, other, ignore=shutil.ignore_patterns("train", "export", "verify"))
        code = cli.main(["train", "--manifest", str(self.manifest_path), "--work", str(other), "--epochs", "1",
                         "--device", "cpu", "--seed", "7"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads((other / "train" / "stage.json").read_text())["report"]["seed"], 7)
        a = dict(np.load(self.work / "train" / "weights.npz"))
        b = dict(np.load(other / "train" / "weights.npz"))
        self.assertTrue(any((a[k] != b[k]).any() for k in a))  # another seed, other weights


def _diagnose():
    """training/scripts/diagnose.py as a module."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("diagnose", HERE.parent / "scripts" / "diagnose.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tree_digest(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


class TinyDiagnose(unittest.TestCase):
    """training/scripts/diagnose.py agrees with evaluate and calibrate and writes nothing.

    The Tiny run, plus recorded attack-lab test requests (no payload_fields),
    the kind `diagnose.py compare` scores as `evaluate` does.
    """

    RUN = "20261211T115127Z"

    @classmethod
    def setUpClass(cls):
        import yaml
        from shrike_training import ingest, stage

        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-diagnose-"))
        cls.raw, cls.work = cls.tmp / "raw", cls.tmp / "work"
        pin = fixtures.build_raw(cls.raw)
        cls.manifest_path = fixtures.manifest(cls.tmp / "manifest.yaml", pin)
        with open(fixtures.REAL_MANIFEST, encoding="utf-8") as f:
            real = {x["name"]: x for x in yaml.safe_load(f)["sources"]}
        with open(cls.manifest_path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        doc["sources"].append(real["attack-lab-test"])
        with open(cls.manifest_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f, sort_keys=False)
        cls.manifest = Manifest(cls.manifest_path)
        ingest.run(cls.manifest, cls.raw, cls.work, ["benign-lab", "benign-lab-test", "payloadsallthethings"])
        paths = [("sqlmap", "sqli", "/index.php?id=1%27+AND+SLEEP(5)--+"),
                 ("sqlmap", "sqli", "/index.php?id=1+UNION+SELECT+username,password+FROM+users--"),
                 ("xsstrike", "xss", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"),
                 ("xsstrike", "xss", "/search?q=%22%3E%3Csvg/onload=confirm(1)%3E"),
                 ("commix", "cmdi", "/ping?host=127.0.0.1%3Bcat+/etc/passwd"),
                 ("commix", "cmdi", "/home")]
        test = [records.request_record(
            id=f"attack-lab-test/{cls.RUN}/{tool}/e{i}", source="attack-lab-test", licence="own", label=label,
            group=f"{cls.RUN}/mutillidae", method=b"GET", target=path.encode(),
            headers=[(b"Host", b"mutillidae.lab.test"), (b"User-Agent", b"Mozilla/5.0 (fixture persona 1)"),
                     (b"Referer", b"http://mutillidae.lab.test/index.php")], body=b"", body_state="none")
            for i, (tool, label, path) in enumerate(paths)]
        # Bodies whose Content-Type training never saw: a form with a charset and a multipart body with its own
        # boundary. The shortcut report must keep that header, or the payload would stop being a form field.
        form = b"target_host=example.org%3Bcat+%2Fetc%2Fpasswd&dns-lookup-php-submit-button=Lookup+DNS"
        boundary = b"fixtureboundary7f3a9c"
        multipart = (b"--" + boundary + b"\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n"
                     b"<script>alert(document.domain)</script>\r\n--" + boundary + b"--\r\n")
        bodies = [("commix", "cmdi", b"application/x-www-form-urlencoded; charset=utf-8", form),
                  ("xsstrike", "xss", b"multipart/form-data; boundary=" + boundary, multipart)]
        test += [records.request_record(
            id=f"attack-lab-test/{cls.RUN}/{tool}/p{i}", source="attack-lab-test", licence="own", label=label,
            group=f"{cls.RUN}/mutillidae", method=b"POST", target=b"/index.php?page=dns-lookup.php",
            headers=[(b"Host", b"mutillidae.lab.test"), (b"User-Agent", b"Mozilla/5.0 (fixture persona 1)"),
                     (b"Referer", b"http://mutillidae.lab.test/index.php"), (b"Content-Type", ctype),
                     (b"Content-Length", str(len(body)).encode())], body=body, body_state="complete")
            for i, (tool, label, ctype, body) in enumerate(bodies)]
        records.write_jsonl_gz(cls.work / "ingest" / "attack-lab-test.jsonl.gz", test)
        doc = json.loads((cls.work / "ingest" / "stage.json").read_text())
        doc["report"]["sources"]["attack-lab-test"] = {"records": len(test)}
        stage.write_stage(cls.work, "ingest", cls.manifest, doc["inputs"], doc["report"])
        steps = [["extract"], ["split"], ["augment"], ["train", "--epochs", EPOCHS, "--device", "cpu"], ["export"],
                 ["calibrate", "--workers", "2"], ["evaluate", "--workers", "2"]]
        out = io.StringIO()
        for args in steps:
            with contextlib.redirect_stdout(out):
                code = cli.main([args[0], "--manifest", str(cls.manifest_path), "--work", str(cls.work), *args[1:]])
            assert code == 0, f"{args[0]} failed"
        cls.diagnose = _diagnose()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_quietly(self, fn, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return fn(*args)

    def test_compare_reproduces_evaluate(self):
        before = _tree_digest(self.work)
        got = self.run_quietly(self.diagnose.compare, self.work, [self.work], [0.5])[self.work]
        self.assertEqual(_tree_digest(self.work), before)  # read-only
        self.assertEqual([n for n, _t in got["points"]][:2], ["block", "detect"])
        rep = json.loads((self.work / "evaluate" / "stage.json").read_text())["report"]["sets"]
        rows = got["rows"]
        benign = {src: a for (kind, src), a in rows.items() if kind == "benign"}
        self.assertEqual(set(benign), set(rep["benign"]["per_source"]))
        for src, a in benign.items():
            e = rep["benign"]["per_source"][src]
            self.assertEqual((a[0], a[1], a[2]),
                             (e["requests"], e["false_positives_at_block"], e["false_positives_at_detect"]), src)
        attacks = {f"{tool}/{cls}": a for (tool, cls), a in rows.items() if tool != "benign"}
        per_tool = rep["attack"]["per_tool_and_class"]
        self.assertEqual(set(attacks), set(per_tool))
        self.assertEqual(sum(a[0] for a in attacks.values()), rep["attack"]["requests"])
        self.assertGreater(len(attacks), 1)
        for k, a in attacks.items():
            self.assertEqual(a[0], per_tool[k]["samples"], k)
            self.assertAlmostEqual(a[1] / a[0], per_tool[k]["rate"], places=12, msg=k)
        hit = sum(a[1] for a in attacks.values())
        self.assertAlmostEqual(hit / rep["attack"]["requests"], rep["attack"]["detection_at_block"], places=12)

    def test_unseen_headers_report(self):
        # The shortcut report: recorded attack requests whose flagged header value no train or validation
        # request holds (the lab Referer here; the persona user agent is in training, so it never counts) are
        # replayed without those headers, and the difference is reported, gross and net.
        from shrike_training import evaluate, split

        rep = json.loads((self.work / "evaluate" / "stage.json").read_text())["report"]
        a, u = rep["sets"]["attack"], rep["sets"]["attack"]["unseen_headers"]
        # Requests set aside on the per-template basis (issue #157; here commix's payload-free `/home`) are not in
        # the attack set, so not in this report either.
        carrying = [r for r in records.read_jsonl_gz(self.work / "split" / "test.jsonl.gz")
                    if r["label"] != "benign" and labels.evaluation_label(r, split.tool_of(r))[1] is None
                    and any(f["kind"] == "header" and f["windows"][1] and
                            records.get_bytes(f, "name").lower() == b"referer" for f in r["fields"])]
        self.assertGreater(len(carrying), 0)
        self.assertEqual(u["requests"], len(carrying))
        self.assertEqual(u["per_header"], {"referer": len(carrying)})  # never content-type or user-agent
        self.assertGreaterEqual(u["body_header_kept_requests"], 2)
        self.assertEqual(len(u["values"]), 1)
        self.assertNotIn("value", u["values"][0])  # attack-lab-test is not public: a shape, not the value
        self.assertEqual(u["values"][0]["shape"], {"kind": "plain URL", "length": "32 to 127", "lab_host": True})
        for kind, k in (("block", "blocked"), ("detect", "detected")):
            self.assertEqual(u[f"{k}_without"], u[k] - u[f"lost_at_{kind}"] + u[f"gained_at_{kind}"])
            self.assertEqual(u[f"net_at_{kind}"], u[f"lost_at_{kind}"] - u[f"gained_at_{kind}"])
            hits = round(a[f"detection_at_{kind}"] * a["requests"])
            self.assertAlmostEqual(u[f"detection_at_{kind}_without"], (hits - u[f"net_at_{kind}"]) / a["requests"])
            for g in ("lost", "gained"):
                self.assertEqual(sum(v[f"{g}_at_{kind}"] for v in u["per_tool_and_class"].values()),
                                 u[f"{g}_at_{kind}"])
        self.assertLessEqual(u["lost_at_block_plain_url_only"], u["lost_at_block"])
        self.assertEqual(any(w.startswith("Detection rests on header values") for w in rep["weaknesses"]),
                         u["lost_at_block"] > 0)
        self.assertNotIn("header values", " ".join(g["gate"].lower() for g in rep["gates"]))
        self.assertIn("## Header values training never saw", (self.work / "evaluate" / "report.md").read_text())
        # The replayed request differs only by the headers taken out, and its body fields are unchanged.
        seen = evaluate._seen_headers([self.work / "split" / "train.jsonl.gz",
                                       self.work / "split" / "validation.jsonl.gz"])
        raw = replay.Raw(self.work)
        bodies = 0
        for rec in carrying:
            names, unseen = evaluate.unseen_header_names(rec, seen)
            self.assertEqual(names, {b"referer"}, rec["id"])
            req = raw.request(rec)
            stripped = evaluate.without_headers(req, names)
            kept = [records.get_bytes(h, "name").lower() for h in stripped["headers"]]
            self.assertNotIn(b"referer", kept)
            self.assertEqual(len(kept), len(req["headers"]) - 1)
            before, _p = shrike_core.normalise(*records.request_parts({"request": req}))
            after, _p = shrike_core.normalise(*records.request_parts({"request": stripped}))
            self.assertFalse([f for f in after if f[0] == "header" and f[1].lower() == b"referer"])
            self.assertEqual([f for f in before if f[0] != "header"], [f for f in after if f[0] != "header"])
            if any(n == b"content-type" for n, _v in unseen):
                bodies += 1
                self.assertTrue([f for f in after if f[0] in ("form", "multipart")], rec["id"])
        self.assertEqual(bodies, 2)

    def test_value_shape(self):
        from shrike_training import evaluate

        shape = evaluate.value_shape
        self.assertEqual(shape(b"http://mutillidae.lab.test/index.php"),
                         {"kind": "plain URL", "length": "32 to 127", "lab_host": True})
        self.assertEqual(shape(b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)")["kind"], "plain text")
        self.assertEqual(shape(b"() { :; }; /bin/cat /etc/passwd")["kind"], "metacharacters")
        self.assertEqual(shape(b"http://x.test/?q=1' OR '1'='1")["kind"], "metacharacters")
        self.assertFalse(shape(b"https://lab.test.example.org/")["lab_host"])
        self.assertEqual(shape(b"x" * 200)["length"], "128 or more")

    def test_tool_and_unflagged_mirror_split(self):
        from shrike_training import split

        for name in ("train", "validation", "test"):
            for rec in records.read_jsonl_gz(self.work / "split" / f"{name}.jsonl.gz"):
                self.assertEqual(self.diagnose._tool(rec), split.tool_of(rec), rec["id"])
                self.assertEqual(self.diagnose._unflagged(rec), split.unflagged(rec), rec["id"])

    def test_ties_agree_with_calibrate(self):
        before = _tree_digest(self.work)
        got = self.run_quietly(self.diagnose.ties, self.work)
        self.assertEqual(_tree_digest(self.work), before)  # read-only
        how = json.loads((self.work / "calibrate" / "stage.json").read_text())["report"]["how"]
        self.assertEqual({k: v["at_or_above"] for k, v in got.items()},
                         {(sens, kind): h["at_or_above"] for sens, d in how.items() for kind, h in d.items()})
        for v in got.values():
            self.assertGreaterEqual(v["tied_below"], 0 if v["tied_score"] is None else 1)

    def test_fields_is_read_only(self):
        before = _tree_digest(self.work)
        self.run_quietly(self.diagnose.fields, self.work, None)
        self.run_quietly(self.diagnose.fields, self.work, "query")
        self.assertEqual(_tree_digest(self.work), before)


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

    def test_browser_standard_headers_are_not_bag_candidates(self):
        # Issue #140: a browser Accept value is the client's shape, never attack evidence; a payload in the
        # same header (outside the standard grammar) stays a candidate.
        from shrike_training import probes

        def hdr(name, start, value):
            return {"kind": "header", "name": name, "decoded": value, "windows": [start, 1]}

        req = {"id": "r", "label": "xss", "source": "payloads", "group": "p", "payload_fields": None,
               "fields": [hdr("Accept", 0, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                          hdr("Accept-Language", 1, "en-US,en;q=0.5"), hdr("Accept-Encoding", 2, "gzip, deflate"),
                          hdr("Accept", 3, "../../../../etc/passwd"), hdr("Accept-Language", 4, "en'; --"),
                          {"kind": "query", "name": "q", "decoded": "<script>", "windows": [5, 1]}]}
        only = {"id": "o", "label": "xss", "source": "payloads", "group": "p", "payload_fields": None,
                "fields": [hdr("Accept", 0, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")]}
        _table, _labels, report, bags = _load([req, only], 6, bags=True)
        self.assertEqual([(r.tolist(), k) for r, _c, k in bags],
                         [([3, 4, 5], ["header:accept", "header:accept-language", "query"])])
        self.assertEqual(report["bag_candidates_browser_headers"], 4)
        self.assertEqual(report["attack_requests_no_candidates"], 1)
        for name, value in (("Accept", "*/*"), ("Accept", "application/json, text/plain, */*"),
                            ("accept-charset", "utf-8, iso-8859-1;q=0.5")):
            self.assertTrue(data.browser_standard({"kind": "header", "name": name, "decoded": value}), value)
        for v in probes.ACCEPT_VALUES:  # every common value fits the grammar
            self.assertTrue(data.browser_standard({"kind": "header", "name": "Accept", "decoded": v}), v)
        # Crafted values from the #143 review: quoted parameters, and names that start with or hold shell,
        # path or template characters.
        crafted = [("Accept", v) for v in (
            'text/html;a="<script>alert(1)</script>"', '*/*;x="$(id)"', "text/html;q=\"' OR 1=1-- \"",
            'a/b;x="; cat /etc/passwd #"', 'text/html;x="../../../etc/passwd"', 'x/y;a="{{7*7}}"',
            'x/y;a="${jndi:ldap://x}"', "../passwd", "$HOME/.ssh", "&&id/x", "text/html;x=1", "a/b;charset=..")]
        crafted += [("Accept-Encoding", v) for v in ("&&id", "$IFS", "..")] + [("Accept-Charset", "&&whoami")]
        for name, value in crafted + [("Accept", "() { :; }; echo x"), ("Accept", "*/*' OR '1'='1"),
                                      ("User-Agent", "*/*"), ("Accept", ""), ("Accept", "text/html," * 100)]:
            self.assertFalse(data.browser_standard({"kind": "header", "name": name, "decoded": value}), value)
        self.assertFalse(data.browser_standard({"kind": "query", "name": "Accept", "decoded": "*/*"}))

    def test_lab_referers_without_a_payload_are_not_bag_candidates(self):
        # Issue #270: the attack lab's tools send their target page as Referer; it says where the tool was. A lab
        # URL with a payload appended, a Referer on another host and a lab-looking value in a form stay candidates.
        def hdr(name, start, value):
            return {"kind": "header", "name": name, "decoded": value, "windows": [start, 1]}

        req = {"id": "r", "label": "cmdi", "source": "payloads", "group": "p", "payload_fields": None,
               "fields": [hdr("Referer", 0, "http://dvwa.lab.test/vulnerabilities/exec/"),
                          hdr("Origin", 1, "https://wiki.lab.test"),
                          hdr("Referer", 2, "http://dvwa.lab.test/vulnerabilities/exec/?ip=1;cat /etc/passwd"),
                          hdr("Referer", 3, "http://dvwa.lab.test.attacker.invalid/x"),
                          {"kind": "form", "name": "ip", "decoded": "http://dvwa.lab.test/", "windows": [4, 1]},
                          {"kind": "form", "name": "ip", "decoded": "127.0.0.1;id", "windows": [5, 1]}]}
        only = {"id": "o", "label": "cmdi", "source": "payloads", "group": "p", "payload_fields": None,
                "fields": [hdr("Referer", 0, "http://dvwa.lab.test/vulnerabilities/exec/")]}
        _table, _labels, report, bags = _load([req, only], 6, bags=True)
        self.assertEqual([(r.tolist(), k) for r, _c, k in bags], [([2, 3, 4, 5], ["header:referer"] * 2 + ["form"] * 2)])
        self.assertEqual(report["bag_candidates_lab_referers"], 3)
        self.assertEqual(report["attack_requests_no_candidates"], 1)
        self.assertTrue(data.lab_header(hdr("referer", 0, "HTTP://Shop.LAB.TEST:8080/")))
        self.assertFalse(data.lab_header(hdr("Referer", 0, "http://lab.test/")))
        self.assertFalse(data.lab_header(hdr("X-Referer", 0, "http://dvwa.lab.test/")))

    def test_near_thresholds_counts_the_band_below_each_threshold(self):
        from shrike_training import evaluate

        cal = np.array([0.0] * 90 + [0.2053] * 9 + [0.3])
        test = np.array([0.0] * 995 + [0.2053] * 4 + [0.25])
        th = {"medium": {"detect": 0.2253, "block": 0.2656}}
        got = evaluate.near_thresholds(th, 0.02, {"calibration": cal, "benign_test": test})
        d = got["thresholds"]["medium detect"]
        self.assertEqual((d["calibration"]["requests"], d["calibration"]["largest_tie"]), (9, 9))
        self.assertAlmostEqual(d["calibration"]["largest_tie_score"], 0.2053)
        self.assertEqual(d["benign_test"]["requests"], 4)
        self.assertEqual(got["thresholds"]["medium block"]["benign_test"]["requests"], 1)  # 0.25 in [0.2456, 0.2656)
        self.assertEqual(got["thresholds"]["medium block"]["calibration"]["requests"], 0)
        # 9 of 100 calibration requests (>= 1%) flag medium detect; 4 of 1,000 test requests (< 1%) do not.
        self.assertEqual([(f["kind"], f["set"]) for f in got["flagged"]], [("detect", "calibration")])
        # 0.5.0's numbers: detect = fitted + 0.02 lands 2e-17 above tie + 0.02 in floating point; the tie counts.
        tie, detect = 0.20530164241790771, 0.22530164241790773
        self.assertLess(tie, detect - 0.02)
        got = evaluate.near_thresholds({"medium": {"detect": detect}}, 0.02, {"calibration": np.array([tie] * 3)})
        self.assertEqual(got["thresholds"]["medium detect"]["calibration"]["requests"], 3)

    def test_engine_rows_apply_the_budget_in_field_order(self):
        fields = [_field(0, 2), _field(5, 0), _field(0, 2), _field(2, 3)]
        self.assertEqual(data.engine_rows(fields), [0, 1, 2, 3, 4])
        self.assertEqual(data.engine_rows(fields, max_windows=3), [0, 1, 2])

    def test_benign_uses_count_fields_of_benign_records(self):
        # Issue #275: row 0 is used by three benign fields (twice in one record), row 1 by one, row 2 only by
        # the payload of an attack record, row 3 by a benign field of that attack record (not a benign record).
        b1 = {"id": "b1", "label": "benign", "source": "lab", "group": "g1", "payload_fields": None,
              "fields": [_field(0, 1, "v0"), _field(0, 1, "v0"), _field(1, 1, "v1")]}
        b2 = {"id": "b2", "label": "benign", "source": "live", "group": "g2", "payload_fields": None,
              "fields": [_field(0, 1, "v0")]}
        a = {"id": "a", "label": "sqli", "source": "payloads", "group": "p", "payload_fields": [0],
             "fields": [_field(2, 1, "v2"), _field(3, 1, "v3")]}
        out = _load([b1, b2, a], 4, benign_uses=True)
        self.assertEqual(len(out), 4)
        self.assertEqual(out[3].tolist(), [3, 1, 0, 0])
        plain = _load([b1, b2, a], 4)
        self.assertEqual(len(plain), 3)
        self.assertEqual(out[1].tolist(), plain[1].tolist())  # labels do not depend on the flag

    def test_benign_weights_spread_only_the_benign_share(self):
        labels = np.array([0, 0, 0, data.CLASS_ID["sqli"], data.CLASS_ID["sqli"], data.CLASS_ID["xss"]])
        uniform, shares = train._class_probabilities(labels, 0.5)
        self.assertTrue(np.allclose(uniform[:3], 0.5 / 3))
        same, _ = train._class_probabilities(labels, 0.5, np.ones(len(labels)))
        self.assertTrue(np.allclose(same, uniform))
        uses = np.array([0, 1, 99, 5, 5, 5])
        self.assertTrue(np.allclose(train.benign_row_weights(uses, "log")[:3], np.log([2.0, 2.0, 100.0])))
        self.assertTrue(np.allclose(train.benign_row_weights(uses, "sqrt")[:3], [1.0, 1.0, np.sqrt(99.0)]))
        with self.assertRaises(ValueError):
            train.benign_row_weights(uses, "cube")
        w = train.benign_row_weights(uses, "log")  # a row never used counts as 1
        p, shares_w = train._class_probabilities(labels, 0.5, w)
        self.assertEqual(shares_w, shares)
        self.assertAlmostEqual(p.sum(), 1.0)
        self.assertAlmostEqual(p[:3].sum(), 0.5)
        self.assertTrue(np.allclose(p[3:], uniform[3:]))  # attack rows are not touched
        self.assertAlmostEqual(p[2] / p[0], np.log(100.0) / np.log(2.0))
        ps, _ = train._class_probabilities(labels, 0.5, train.benign_row_weights(uses, "sqrt"))
        self.assertAlmostEqual(ps[:3].sum(), 0.5)
        self.assertAlmostEqual(ps[2] / ps[0], np.sqrt(99.0))
        with self.assertRaises(ValueError):
            train._class_probabilities(labels, 0.5, np.zeros(len(labels)))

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

    def test_config_widths(self):
        # Issue #291: a width sets channels and hidden units; nothing else changes, and nothing else is accepted.
        self.assertEqual(M.config(M.CHANNELS), M.config())
        small = M.config(96)
        self.assertEqual({k for k in small if small[k] != M.config()[k]}, {"channels", "hidden"})
        for w in M.WIDTHS:
            self.assertEqual(M.check_config(M.config(w)), M.config(w))
        with self.assertRaises(ValueError):
            M.config(100)
        for bad in (dict(M.config(), hidden=64), dict(M.config(), kernel=5), dict(M.config(), channels=100), [],
                    None):
            with self.assertRaises(ValueError):
                M.check_config(bad)
        self.assertEqual(M.torch_model(small).config, small)

    def test_graph_matches_pytorch(self):
        # The hand-written ONNX graph against PyTorch on random weights and batch statistics, at the baseline
        # width and a smaller one (issue #291).
        for width in (None, 96):
            with self.subTest(width=width):
                self._graph_matches_pytorch(width)

    def _graph_matches_pytorch(self, width):
        import numpy as np

        torch.manual_seed(0)
        net = M.torch_model(M.config(width))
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

    def test_engine_sessions_keep_activations_float(self):
        # Issues #137 and #210: with all graph optimisations, ONNX Runtime fuses each weight DequantizeLinear and
        # its MatMul into MatMulNBits, which by default quantises the activations to int8 with code that differs
        # by CPU class. The engine's sessions (and bundlecheck.session, which export and the golden check use)
        # set accuracy level 1, so a quantised model computes as its unoptimised float graph does.
        torch.manual_seed(0)
        net = M.torch_model()
        net.eval()
        rng = np.random.default_rng(2)
        tokens = np.full((32, M.SEQUENCE), M.PADDING, np.int64)
        for i in range(32):
            n = int(rng.integers(1, M.SEQUENCE))
            tokens[i, 0] = 256 + rng.integers(0, 14)
            tokens[i, 1:1 + n] = rng.integers(0, 256, n)
        model = M.onnx_model(M.folded_weights(net.state_dict()), quantised=True).SerializeToString()

        plain = onnxruntime.SessionOptions()
        plain.graph_optimization_level = onnxruntime.GraphOptimizationLevel.ORT_DISABLE_ALL
        reference = onnxruntime.InferenceSession(model, plain, providers=["CPUExecutionProvider"]).run(
            ["probabilities"], {"tokens": tokens})[0].astype(np.float64)

        def run(config):
            return bundlecheck.session(model, config=config).run(
                ["probabilities"], {"tokens": tokens})[0].astype(np.float64)

        self.assertLess(float(np.abs(run(bundlecheck.SESSION_CONFIG) - reference).max()), 1e-6)
        # At ONNX Runtime's default level the same model moves: the test notices if the fusion or the setting's
        # meaning changes.
        int8 = run(_with_int8_activations(bundlecheck.SESSION_CONFIG))
        self.assertGreater(float(np.abs(int8 - reference).max()), 1e-5)

    def test_session_config_matches_the_engine(self):
        # bundlecheck.SESSION_CONFIG and engine-ml's session::SESSION_CONFIG are one list (C6 "The model").
        import re

        src = (HERE.parent.parent / "crates" / "engine-ml" / "src" / "session.rs").read_text(encoding="utf-8")
        block = re.search(r"pub const SESSION_CONFIG: &\[\(&str, &str\)\] = &\[(.*?)\];", src, re.S).group(1)
        rust = tuple(re.findall(r'\("([^"]+)", "([^"]*)"\)', block))
        self.assertEqual(rust, bundlecheck.SESSION_CONFIG)
        self.assertIn(("session.qdq_matmulnbits_accuracy_level", "1"), rust)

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

    def test_thresholds_clear_a_tied_mass(self):
        # Issue #124, as in 0.3.0: 622 of 12,350 benign requests share one score, 8 score above it.
        tie = 0.052772462368011475
        scores = np.concatenate([np.full(622, tie), [0.204, 0.204, 0.185, 0.185, 0.116, 0.102, 0.096, 0.096],
                                 np.linspace(0.0, 0.05, 12_350 - 630)])
        t, how = data.fit_thresholds(scores)
        h = how["medium"]["detect"]
        self.assertEqual(h["allowed"], 12)
        fitted = h["ties"]["fitted"]
        self.assertEqual(fitted, float(np.nextafter(tie, 1)))  # one rounding step above the tie
        self.assertEqual(h["ties"]["top_below_fitted"], tie)
        self.assertEqual(h["ties"]["top_below_fitted_count"], 622)
        self.assertEqual(h["ties"]["within_margin_of_fitted"],
                         int(((scores < fitted) & (fitted - scores < data.TIE_MARGIN)).sum()))
        self.assertGreater(h["ties"]["within_margin_of_fitted"], 622)
        # Strictly more than the margin: a drift of exactly the tolerance still leaves the tie below.
        self.assertFalse(tie + data.TIE_MARGIN >= t["medium"]["detect"])
        self.assertGreater(h["ties"]["margin_below"], data.TIE_MARGIN)
        self.assertLessEqual(h["ties"]["raised_by"], data.TIE_MARGIN + 1e-12)
        self.assertFalse(h["ties"]["margin_reduced"])
        self.assertLessEqual(h["at_or_above"], h["allowed"])
        self.assertTrue(h["attainable"])
        # The top benign score sets medium block; the threshold moves the margin above it.
        self.assertAlmostEqual(t["medium"]["block"], 0.204 + data.TIE_MARGIN)
        self.assertEqual(how["medium"]["block"]["ties"]["top_below_fitted_count"], 2)
        bundlecheck.check_order(t)

    def _check_bounded(self, scores):
        """Every threshold: raised by at most the margin, allowed counts hold, also after a drift of the margin."""
        t, how = data.fit_thresholds(scores)
        bundlecheck.check_order(t)
        for sens, pair in how.items():
            for kind, h in pair.items():
                self.assertTrue(h["attainable"], (sens, kind))
                self.assertLessEqual(h["ties"]["raised_by"], data.TIE_MARGIN + 1e-12, (sens, kind))
                self.assertLessEqual(h["at_or_above"], h["allowed"], (sens, kind))
                if h["ties"]["margin_reduced"]:  # capped at 1.0: the margin is smaller, and reported
                    self.assertEqual(t[sens][kind], 1.0)
                    self.assertLess(h["ties"]["margin_below"], data.TIE_MARGIN)
                    continue
                for sign in (1.0, -1.0):  # every score moved by exactly the tolerance
                    self.assertLessEqual(int((scores + sign * data.TIE_MARGIN >= t[sens][kind]).sum()), h["allowed"])
        return t, how

    def test_margin_on_a_smooth_distribution(self):
        # No ties (prefilter v2 removed 0.3.0's tie at `/`): the raise stays the margin, and high detect still
        # admits a good part of its allowed count instead of jumping to the next gap in the scores.
        scores = np.random.default_rng(3).beta(0.5, 12, 12_350)
        t, how = self._check_bounded(scores)
        h = how["high"]["detect"]
        self.assertEqual(h["allowed"], 123)
        self.assertGreater(h["at_or_above"], 0.5 * h["allowed"])
        self.assertLess(t["high"]["detect"], t["medium"]["detect"])

    def test_margin_on_a_mixture_keeps_the_sensitivities_apart(self):
        # 97% low scores and a 3% uniform tail: an unbounded raise put all six thresholds at one value.
        rng = np.random.default_rng(5)
        scores = np.concatenate([rng.beta(1, 60, 11_980), rng.uniform(0, 1, 370)])
        t, how = self._check_bounded(scores)
        self.assertLess(t["high"]["detect"], t["medium"]["detect"])
        self.assertLess(t["medium"]["detect"], t["low"]["detect"])
        self.assertTrue(how["low"]["block"]["ties"]["margin_reduced"])  # the tail reaches 0.999: capped
        self.assertGreater(how["high"]["detect"]["at_or_above"], 0.5 * how["high"]["detect"]["allowed"])

    def test_a_drift_within_the_margin_adds_no_false_positive(self):
        rng = np.random.default_rng(7)
        scores = np.concatenate([rng.beta(1, 30, 20_000), np.full(900, 0.07), np.full(300, 0.31)])
        t, how = data.fit_thresholds(scores)
        for _ in range(20):
            drifted = scores + rng.uniform(-1.0, 1.0, len(scores)) * data.TIE_MARGIN
            for sens, pair in t.items():
                for kind, th in pair.items():
                    self.assertLessEqual(int((drifted >= th).sum()), how[sens][kind]["allowed"], (sens, kind))

    def test_with_margin_caps_at_one(self):
        self.assertEqual(data.with_margin([0.1, 0.5], 0.05), (0.05, False))  # nothing below: unchanged
        t, capped = data.with_margin([0.5, 0.2], float(np.nextafter(0.5, 1)))
        self.assertFalse(capped)
        self.assertGreater(t - 0.5, data.TIE_MARGIN)
        self.assertLessEqual(t - 0.5, data.TIE_MARGIN + 1e-12)
        # A top benign score of 0.99: low block is capped at 1.0 with a reduced margin, not failed.
        t, how = data.fit_thresholds([0.99, 0.2])
        h = how["low"]["block"]
        self.assertTrue(h["attainable"])
        self.assertEqual(t["low"]["block"], 1.0)
        self.assertTrue(h["ties"]["margin_reduced"])
        self.assertAlmostEqual(h["ties"]["margin_below"], 0.01)
        bundlecheck.check_order(t)
        # A score of 1 is still not attainable (no threshold up to 1 excludes it).
        _t, how = data.fit_thresholds([1.0, 0.2])
        self.assertFalse(how["low"]["block"]["attainable"])

    def test_tie_margin_is_the_golden_tolerance(self):
        self.assertEqual(data.TIE_MARGIN, bundlecheck.GOLDEN_TOLERANCE)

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
