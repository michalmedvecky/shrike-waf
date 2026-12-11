"""Unit tests for the attack-lab ingest adapter (AttackLabExport).

Builds a tiny C7 export and a ground-truth sidecar in a temporary directory
and checks the four aggregate sources, held out by target. Stdlib only (no
shrike_core), so it runs anywhere `scripts/check pipeline` does.
"""

import gzip
import hashlib
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import adapters, records  # noqa: E402

T = "2026-12-11T12:00:{:02d}.000Z"  # second s -> a time inside window s


def ev(sec, host, ident):
    e = {
        "id": ident, "time": T.format(sec), "site": "default",
        "client": {"address": "127.0.0.1", "port": 40000 + sec},
        "peer": None, "method": "GET", "target": f"/x?i={sec}",
        "headers": [{"name": "Host", "value": host}],
        "body": {"state": "none", "size_bytes": None, "prefix_base64": ""},
        "decisions": [], "action": "allow", "status": None, "enforced_by": None,
        "failure_reason": None, "duration_ms": 0.1, "revision": 1,
        "flags": ["unredacted"], "label": "none",
    }
    return e


def window(a, b, tool, cls, target, split, kind):
    return {"start": T.format(a), "end": T.format(b), "tool": tool, "intended_class": cls,
            "target": target, "split_target": split, "kind": kind}


class AttackLab(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-attack-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.run = self.tmp / "recordings" / "attack" / "run1"
        (self.run / "export").mkdir(parents=True)

    def write(self, evs, windows):
        data = self.run / "export" / "events.jsonl.gz"
        with gzip.open(data, "wt", encoding="utf-8", newline="\n") as f:
            for e in evs:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
        meta = {
            "format": "shrike-events", "format_version": 1,
            "created_at": "2026-12-11T12:30:00.000Z", "shriked_version": "0.0.0",
            "instance": "shrike-attack", "event_count": len(evs),
            "data": {"file": "events.jsonl.gz", "size_bytes": data.stat().st_size,
                     "sha256": hashlib.sha256(data.read_bytes()).hexdigest()},
            "redaction": {"placeholder": "__redacted_<n>__",
                          "unredacted_count": sum("unredacted" in e["flags"] for e in evs)},
        }
        (self.run / "export" / "manifest.json").write_text(json.dumps(meta))
        with open(self.run / "ground-truth.jsonl", "w", encoding="utf-8") as f:
            for w in windows:
                f.write(json.dumps(w) + "\n")

    def read(self, kind, split):
        src = {"name": "attack-lab", "kind": "benign" if kind == "benign" else "attack", "licence": "own"}
        rep = {}
        recs = list(adapters.AttackLabExport(kind, split).read(src, self.tmp, None, rep))
        return recs, rep

    def test_routing_by_kind_and_target(self):
        evs = [
            ev(1, "dvwa.lab.test", "a1"),          # window 1: attack/train sqli
            ev(2, "mutillidae.lab.test", "a2"),    # window 2: attack/test sqli
            ev(3, "dvwa.lab.test", "a3"),          # window 3: benign/train
            ev(4, "mutillidae.lab.test", "a4"),    # window 4: benign/test
            ev(9, "dvwa.lab.test", "a5"),          # no window -> unlabelled
        ]
        wins = [
            window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack"),
            window(2, 2, "sqlmap", "sqli", "mutillidae", "test", "attack"),
            window(3, 3, "baseline", "benign", "dvwa", "train", "benign"),
            window(4, 4, "baseline", "benign", "mutillidae", "test", "benign"),
        ]
        self.write(evs, wins)

        recs, rep = self.read("attack", "train")
        self.assertEqual([r["label"] for r in recs], ["sqli"])
        self.assertEqual(recs[0]["group"], "run1/dvwa")
        self.assertEqual(recs[0]["source"], "attack-lab")
        self.assertEqual(rep["runs"]["run1"]["read"], 1)
        self.assertEqual(rep["runs"]["run1"]["unlabelled"], 1)

        recs, _ = self.read("attack", "test")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("sqli", "run1/mutillidae")])

        recs, _ = self.read("benign", "train")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("benign", "run1/dvwa")])

        recs, _ = self.read("benign", "test")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("benign", "run1/mutillidae")])

    def test_overlapping_windows_refused(self):
        self.write([ev(1, "dvwa.lab.test", "a1")],
                   [window(1, 5, "nuclei", "sqli", "dvwa", "train", "attack"),
                    window(3, 7, "nuclei", "xss", "dvwa", "train", "attack")])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_redacted_export_refused(self):
        evs = [ev(1, "dvwa.lab.test", "a1")]
        evs[0]["flags"] = []  # not unredacted -> unredacted_count 0 != event_count
        self.write(evs, [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_label_outside_request(self):
        # The label never appears in the recorded request: the record carries
        # only method, target, headers, body (no tool/class/target fields).
        self.write([ev(1, "dvwa.lab.test", "a1")],
                   [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")])
        recs, _ = self.read("attack", "train")
        req = json.dumps(recs[0]["request"])
        for leak in ("nuclei", "sqli", "train"):
            self.assertNotIn(leak, req)


if __name__ == "__main__":
    unittest.main()
