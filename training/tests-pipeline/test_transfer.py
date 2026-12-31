"""Tests of the transfer split (issue #296, section 3): split value `transfer`, scripts/transfer_split.py.

Run: scripts/check pipeline (needs shrike_core for the dedup key, as extract does).
"""

import contextlib
import copy
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

import yaml

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))

import fixtures  # noqa: E402

try:
    import shrike_core  # noqa: F401
except ImportError as e:
    raise unittest.SkipTest(f"the transfer split needs shrike_core: {e}") from None

import transfer_split as ts  # noqa: E402
from shrike_training import dedup, extract, ingest, records, split, windows  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import sha256_file  # noqa: E402

STORAGE = ("dufs.lab.test", "files.lab.test", "dav.lab.test", "filer.lab.test", "s3.lab.test")


def word(i):
    """A letters-only name per number: the dedup key folds digits, so numbered paths would all be one key."""
    out = ""
    while True:
        out, i = chr(97 + i % 26) + out, i // 26
        if not i:
            return out


def lab(i, group, host="dufs.lab.test", path=None, source="benign-lab-storage"):
    return records.request_record(
        id=f"{source}/r/{i}", source=source, licence="own", label="benign", group=group, method=b"PROPFIND",
        target=(path or f"/sync/folder-{word(i)}/").encode(), headers=[(b"Host", host.encode()), (b"Depth", b"1")],
        body=b"", body_state="none")


def oa(i, path=None):
    return records.request_record(
        id=f"openappsec-legitimate/browsing_1.json/{i}", source="openappsec-legitimate", licence="Apache-2.0",
        label="benign", group="openappsec-legitimate/browsing_1.json", method=b"GET",
        target=(path or f"/catalog/item-{word(i)}?view=grid").encode(), headers=[(b"Host", b"shop.example")],
        body=b"", body_state="none")


def key_of(rec):
    return dedup.key(extract.fields_of(rec)[0])


class TransferSplit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = Manifest()
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-transfer-"))
        # 40 personas of 5 requests each; one request repeats, one is in the reference split.
        cls.lab = [lab(i, f"20270101T000000Z/p{i // 5}", STORAGE[i % len(STORAGE)]) for i in range(200)]
        cls.lab.append(lab(1000, "20270101T000000Z/p3", path=f"/sync/folder-{word(7)}/"))  # a repeat of record 7
        cls.lab.append(lab(1001, "20270101T000000Z/p9", path="/sync/in-v3/"))
        same = lab(11, "g", STORAGE[11 % len(STORAGE)]) | {"id": "openappsec-legitimate/browsing_1.json/1000",
                                                          "source": "openappsec-legitimate", "group": "oa"}
        cls.oa = [oa(i) for i in range(60)] + [same]  # the same request as lab record 11
        cls.lab_path = cls.tmp / "lab.jsonl.gz"
        cls.oa_path = cls.tmp / "oa.jsonl.gz"
        records.write_jsonl_gz(cls.lab_path, cls.lab)
        records.write_jsonl_gz(cls.oa_path, cls.oa)
        cls.ref = cls.tmp / "ref"
        cls.write_reference(cls.ref, [key_of(lab(0, "x", path="/sync/in-v3/"))])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    @staticmethod
    def write_reference(work, test_keys):
        d = work / "split"
        d.mkdir(parents=True)
        outputs = {}
        for s, keys in (("train", []), ("validation", []), ("test", test_keys)):
            records.write_jsonl_gz(d / f"{s}.jsonl.gz", [{"id": f"r/{k}", "dedup_key": k} for k in keys])
            outputs[f"{s}.jsonl.gz"] = sha256_file(d / f"{s}.jsonl.gz")
        (d / "stage.json").write_text(json.dumps({"stage": "split", "outputs": outputs}))
        (work / "extract").mkdir()
        (work / "extract" / "stage.json").write_text(json.dumps({"report": {"shrike_core": windows.versions()}}))

    def build(self, name, parts=None, **kw):
        parts = parts or [("lab", self.lab_path, "group")]
        return ts.build(self.tmp / name, self.ref, parts, manifest=self.manifest, **{"floor": 10, **kw})

    def test_split_value_keeps_transfer_out_of_train_validation_and_test(self):
        for name in ("benign-lab-storage", "openappsec-legitimate"):
            self.assertEqual(self.manifest.source(name)["split"], "transfer")
        src = self.manifest.source("benign-lab-storage")
        self.assertIsNone(split.destination(src, "public"))
        self.assertIsNone(split.destination(src, "private"))
        self.assertEqual(self.manifest.source("benign-lab-storage")["hosts"], list(STORAGE))
        self.assertIsNone(ingest.refusal(self.manifest.source("benign-lab-storage")))
        # A transfer record that reached train is an error of the split check.
        d = self.tmp / "badsplit"
        d.mkdir()
        rec = {"id": "benign-lab-storage/r/1", "source": "benign-lab-storage", "label": "benign", "group": "g/p1",
               "dedup_key": "k", "fields": [], "payload_fields": None}
        for s in split.SPLITS:
            records.write_jsonl_gz(d / f"{s}.jsonl.gz", [rec] if s == "train" else [])
        errors = split.check_files(self.manifest, d, "private")
        self.assertTrue(any("has split transfer" in e for e in errors), errors)

    def test_groups_dedup_reference_and_held_back_part(self):
        rep = self.build("one")
        part = rep["parts"]["lab"]
        self.assertEqual(part["records"], 202)
        self.assertEqual((part["duplicates"], part["in_reference"]), (1, 1))
        self.assertEqual(part["kept"] + part["held"], 200)
        self.assertEqual(part["groups_on_both_sides"], 0)
        kept = list(records.read_jsonl_gz(self.tmp / "one" / "lab.jsonl.gz"))
        held = list(records.read_jsonl_gz(self.tmp / "one" / "lab-held.jsonl.gz"))
        self.assertEqual((len(kept), len(held)), (part["kept"], part["held"]))
        self.assertGreater(len(held), 0)
        for r in held:
            self.assertTrue(ts.held_back(r["group"]))
        for r in kept:
            self.assertFalse(ts.held_back(r["group"]))
        # The rule as #296 states it, written out.
        import hashlib
        for r in kept + held:
            h = int(hashlib.sha256(("d2-holdout-20261230" + r["group"]).encode()).hexdigest(), 16) % 10 == 0
            self.assertEqual(h, r in held)
        ids = [r["id"] for r in kept]
        self.assertEqual(ids, [r["id"] for r in self.lab if r["id"] in set(ids)])  # input order
        self.assertNotIn("benign-lab-storage/r/1000", ids + [r["id"] for r in held])
        self.assertNotIn("benign-lab-storage/r/1001", ids + [r["id"] for r in held])
        doc = json.loads((self.tmp / "one" / "transfer.json").read_text())
        self.assertEqual(doc, rep)
        self.assertEqual(part["kept_sha256"], sha256_file(self.tmp / "one" / "lab.jsonl.gz"))
        self.assertEqual(part["held_sha256"], sha256_file(self.tmp / "one" / "lab-held.jsonl.gz"))
        self.assertEqual(part["input_sha256"], sha256_file(self.lab_path))
        self.assertEqual(doc["manifest_sha256"], self.manifest.sha256)
        self.assertEqual(doc["rules"]["salt"], "d2-holdout-20261230")
        self.assertIn("commit", doc["code"])
        self.assertEqual(doc["normaliser"]["reference"], doc["normaliser"]["current"])
        # Deterministic.
        again = self.build("again")
        self.assertEqual(again["parts"]["lab"]["kept_sha256"], part["kept_sha256"])

    def test_second_part_by_dedup_key_and_across_parts(self):
        rep = self.build("two", [("lab", self.lab_path, "group"), ("oa", self.oa_path, "dedup")])
        o = rep["parts"]["oa"]
        self.assertEqual(o["records"], 61)
        self.assertEqual(o["duplicates"], 1)  # its last record repeats a lab request; the earlier part keeps it
        held = list(records.read_jsonl_gz(self.tmp / "two" / "oa-held.jsonl.gz"))
        kept = list(records.read_jsonl_gz(self.tmp / "two" / "oa.jsonl.gz"))
        self.assertEqual(len(held) + len(kept), 60)
        for r in held:
            self.assertTrue(ts.held_back(key_of(r)))
        for r in kept:
            self.assertFalse(ts.held_back(key_of(r)))
        self.assertEqual(o["sources"], {"openappsec-legitimate": 61})

    def test_floor_counts_after_the_held_back_part(self):
        kept = self.build("floor-probe")["parts"]["lab"]["kept"]
        self.assertEqual(self.build("floor-exact", floor=kept)["parts"]["lab"]["kept"], kept)
        with self.assertRaisesRegex(ts.TransferError, "below the floor"):
            self.build("floor", floor=kept + 1)
        self.assertEqual(sorted(p.name for p in (self.tmp / "floor").iterdir()), ["transfer.json"])
        doc = json.loads((self.tmp / "floor" / "transfer.json").read_text())
        self.assertEqual(doc["below_floor"], {"lab": kept})
        self.assertEqual(ts.FLOOR, 2000)

    def test_refusals(self):
        bad = self.tmp / "bad"
        bad.mkdir()
        cases = {
            "cloud": ([lab(1, "g/p1", host="cloud.lab.test")], "host cloud.lab.test is not one of"),
            "auto": ([lab(1, "g/p1", host="wp.lab.test", source="benign-lab")], "has split auto, not transfer"),
            "unknown": ([lab(1, "g/p1", source="nowhere")], "not in"),
            "value": ([records.value_record(id="v", source="openappsec-legitimate", licence="x", label="benign",
                                            group="g", value=b"x")], "not a request record"),
        }
        for name, (recs, msg) in cases.items():
            with self.subTest(name):
                p = bad / f"{name}.jsonl.gz"
                records.write_jsonl_gz(p, recs)
                with self.assertRaisesRegex(ts.TransferError, msg):
                    ts.build(self.tmp / f"bad-{name}", self.ref, [("x", p, "group")], manifest=self.manifest)
        with self.assertRaisesRegex(ts.TransferError, "key must be one of"):
            self.build("badkey", [("lab", self.lab_path, "persona")])
        with self.assertRaisesRegex(ts.TransferError, "unique"):
            self.build("dup", [("lab", self.lab_path, "group"), ("lab", self.oa_path, "dedup")])
        with self.assertRaisesRegex(ts.TransferError, "not empty"):
            self.build("one-more")
            self.build("one-more")
        # A reference split file that no longer matches its stage.
        ref = self.tmp / "ref-changed"
        shutil.copytree(self.ref, ref)
        records.write_jsonl_gz(ref / "split" / "train.jsonl.gz", [{"id": "x", "dedup_key": "y"}])
        with self.assertRaisesRegex(ts.TransferError, "does not match its hash"):
            ts.build(self.tmp / "changed", ref, [("lab", self.lab_path, "group")], manifest=self.manifest)
        # Reference keys written by another normaliser or module build (#298 review S1): no key would match.
        for what, change, msg in (("version", ("normaliser_version", 99), "no key would match"),
                                  ("module", ("module_sha256", "0" * 64), "use the reference's build")):
            with self.subTest(what):
                other = self.tmp / f"ref-{what}"
                shutil.copytree(self.ref, other)
                doc = {"report": {"shrike_core": windows.versions() | dict([change])}}
                (other / "extract" / "stage.json").write_text(json.dumps(doc))
                with self.assertRaisesRegex(ts.TransferError, msg):
                    ts.build(self.tmp / f"norm-{what}", other, [("lab", self.lab_path, "group")],
                             manifest=self.manifest)

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ts.main([str(self.tmp / "cli"), str(self.ref), "--part", "lab", str(self.lab_path), "group",
                            "--floor", "10"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["parts"]["lab"]["records"], 202)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = ts.main([str(self.tmp / "cli-floor"), str(self.ref), "--part", "lab", str(self.lab_path), "group"])
        self.assertEqual(code, 1)
        self.assertIn("below the floor of 2000", err.getvalue())


class StorageIngest(unittest.TestCase):
    """Ingest files the lab's file-storage hosts under benign-lab-storage, with persona groups, and nothing else."""

    def test_ingest_routes_storage_hosts(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-storage-"))
        self.addCleanup(shutil.rmtree, tmp)
        real = {s["name"]: s for s in yaml.safe_load(fixtures.REAL_MANIFEST.read_text(encoding="utf-8"))["sources"]}
        path = tmp / "manifest.yaml"
        with open(path, "w", encoding="utf-8") as f:
            yaml.safe_dump({"version": 1, "sources": [copy.deepcopy(real[n]) for n in
                                                      ("benign-lab", "benign-lab-test", "benign-lab-storage")]},
                           f, sort_keys=False)
        manifest = Manifest(path)
        run = "20270101T000000Z"
        evs = []
        for n, (persona, host) in enumerate([(1, "dufs.lab.test"), (1, "cloud.lab.test"), (2, "s3.lab.test"),
                                             (3, "wp.lab.test"), (2, "dav.lab.test")], 1):
            evs.append(fixtures._event(run, n, persona, "GET", f"/f/{n}", [("Host", host)]))
        fixtures.write_export(fixtures.export_dir(tmp / "raw", run), evs)
        with contextlib.redirect_stdout(io.StringIO()):
            ingest.run(manifest, tmp / "raw", tmp / "work", ["benign-lab-storage"])
        got = list(records.read_jsonl_gz(tmp / "work" / "ingest" / "benign-lab-storage.jsonl.gz"))
        self.assertEqual([records.get_bytes(r["request"], "target") for r in got], [b"/f/1", b"/f/3", b"/f/5"])
        # Personas are numbered over every event of the run, as for benign-lab.
        self.assertEqual([r["group"] for r in got], [f"{run}/p0", f"{run}/p1", f"{run}/p1"])
        self.assertEqual({r["source"] for r in got}, {"benign-lab-storage"})


if __name__ == "__main__":
    unittest.main()
