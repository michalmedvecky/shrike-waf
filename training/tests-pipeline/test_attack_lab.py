"""Unit tests for the attack-lab ingest adapter (AttackLabExport).

Builds a tiny C7 export with its sidecars (ground truth, excluded windows,
lab commit) in a temporary directory and checks the four aggregate sources,
held out by target and by tool. Stdlib only, so it runs anywhere; with
shrike_core present (`scripts/check pipeline` builds it), one test also
compares dedup keys.
"""

import gzip
import hashlib
import importlib.util
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import adapters, manifest, records  # noqa: E402

try:  # the dedup-key test needs the normaliser (scripts/check pipeline builds it)
    from shrike_training import dedup, extract  # noqa: E402
except ImportError:
    extract = None

RUN = "20261211T120000Z"
COMMIT = "0" * 40
HOSTS = {"train": ["dvwa.lab.test", "juice.lab.test", "webgoat.lab.test", "sink.lab.test"],
         "test": ["mutillidae.lab.test", "sink-test.lab.test"]}
REPO = HERE.parent.parent
T = "2026-12-11T12:{:02d}:{:02d}.{:03d}Z"


def at(sec, ms=0):
    """A time `sec` seconds after 12:00:00 (sec < 3600)."""
    return T.format(sec // 60, sec % 60, ms)


def ev(sec, host, ident, ua=None, ms=0):
    headers = [{"name": "Host", "value": host}]
    if ua is not None:
        headers.append({"name": "User-Agent", "value": ua})
    return {
        "id": ident, "time": at(sec, ms), "site": "default",
        "client": {"address": "127.0.0.1", "port": 40000 + sec},
        "peer": None, "method": "GET", "target": f"/x?i={sec}",
        "headers": headers,
        "body": {"state": "none", "size_bytes": None, "prefix_base64": ""},
        "decisions": [], "action": "allow", "status": None, "enforced_by": None,
        "failure_reason": None, "duration_ms": 0.1, "revision": 1,
        "flags": ["unredacted"], "label": "none",
    }


def window(a, b, tool, cls, target, split, kind, ms_end=999):
    return {"start": at(a), "end": at(b, ms_end), "tool": tool, "intended_class": cls,
            "target": target, "host": f"{target}.lab.test", "split_target": split, "kind": kind}


class AttackLab(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-attack-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.run_dir = self.tmp / "recordings" / "attack" / RUN
        (self.run_dir / "export").mkdir(parents=True)

    def write(self, evs, windows, excluded=(), event_count=None, commit=COMMIT, failopen=False):
        data = self.run_dir / "export" / "events.jsonl.gz"
        with gzip.open(data, "wt", encoding="utf-8", newline="\n") as f:
            for e in evs:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
        n = len(evs) if event_count is None else event_count
        meta = {
            "format": "shrike-events", "format_version": 1,
            "created_at": "2026-12-11T13:30:00.000Z", "shriked_version": "0.0.0",
            "instance": "shrike-attack", "event_count": n,
            "data": {"file": "events.jsonl.gz", "size_bytes": data.stat().st_size,
                     "sha256": hashlib.sha256(data.read_bytes()).hexdigest()},
            "redaction": {"placeholder": "__redacted_<n>__",
                          "unredacted_count": n if event_count is not None
                          else sum("unredacted" in e["flags"] for e in evs)},
        }
        (self.run_dir / "export" / "manifest.json").write_text(json.dumps(meta))
        with open(self.run_dir / "ground-truth.jsonl", "w", encoding="utf-8") as f:
            for w in windows:
                f.write(json.dumps(w) + "\n")
        with open(self.run_dir / "excluded-windows.jsonl", "w", encoding="utf-8") as f:
            for a, b in excluded:
                f.write(json.dumps({"reason": "failopen-check", "start": at(a), "end": at(b, 999)}) + "\n")
        if commit is not None:
            (self.run_dir / "lab-commit.txt").write_text(commit + "\n")
        fo = self.run_dir / "failopen.txt"
        if failopen:
            fo.write_text("result: PASS\n")
        elif fo.exists():
            fo.unlink()

    def read(self, kind, split, runs=(RUN,), hosts=None):
        src = {"name": "attack-lab", "kind": "benign" if kind == "benign" else "attack",
               "licence": "own", "runs": [{"run": r, "lab_commit": COMMIT} for r in runs],
               "hosts": HOSTS[split] if hosts is None else hosts}
        rep = {}
        recs = list(adapters.AttackLabExport(kind, split).read(src, self.tmp, None, rep))
        return recs, rep

    def test_routing_by_kind_and_target(self):
        evs = [
            ev(1, "dvwa.lab.test", "a1"),          # window 1: attack/train sqli
            ev(2, "mutillidae.lab.test", "a2"),    # window 2: attack/test sqli
            ev(3, "dvwa.lab.test", "a3"),          # window 3: benign/train
            ev(4, "mutillidae.lab.test", "a4"),    # window 4: benign/test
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
        self.assertEqual(recs[0]["group"], f"{RUN}/dvwa")
        self.assertEqual(recs[0]["id"], f"attack-lab/{RUN}/nuclei/a1")
        self.assertEqual(rep["runs"][RUN]["read"], 1)
        self.assertEqual(rep["exports"][RUN]["lab_commit"], COMMIT)

        recs, _ = self.read("attack", "test")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("sqli", f"{RUN}/mutillidae")])
        recs, _ = self.read("benign", "train")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("benign", f"{RUN}/dvwa")])
        recs, _ = self.read("benign", "test")
        self.assertEqual([(r["label"], r["group"]) for r in recs], [("benign", f"{RUN}/mutillidae")])

    def test_held_out_tool_never_trains(self):
        # A held-out tool on a TRAIN target (a driver mistake) still yields
        # nothing for the train source; the test source is unaffected.
        tools = ["sqlmap", "dalfox", "zap", "nuclei-tags"]
        evs = [ev(i * 2 + 1, "dvwa.lab.test", f"h{i}") for i in range(len(tools))]
        wins = [window(i * 2 + 1, i * 2 + 1, t, "sqli", "dvwa", "train", "attack") for i, t in enumerate(tools)]
        self.write(evs, wins)
        recs, rep = self.read("attack", "train")
        self.assertEqual(recs, [])
        self.assertEqual(rep["runs"][RUN]["held_out_tool"], len(tools))

    def test_nikto_trains(self):
        # Decision 0006 rule 4, product owner 2026-12-12: nikto's recordings
        # on a training target feed the train source; it is not held out.
        self.assertIn("nikto", adapters.TRAIN_TOOLS)
        self.assertNotIn("nikto", adapters.PENDING_TOOLS | adapters.HELD_OUT_TOOLS)
        self.write([ev(1, "juice.lab.test", "n1"), ev(3, "mutillidae.lab.test", "n2")],
                   [window(1, 1, "nikto", "other_attack", "juice", "train", "attack"),
                    window(3, 3, "nikto", "other_attack", "mutillidae", "test", "attack")])
        recs, rep = self.read("attack", "train")
        self.assertEqual([(r["label"], r["id"].split("/")[2]) for r in recs], [("other_attack", "nikto")])
        self.assertEqual(rep["runs"][RUN]["pending_tool"], 0)
        recs, _ = self.read("attack", "test")
        self.assertEqual(len(recs), 1)

    def test_pending_tool_never_trains(self):
        # A tool still waiting for a rule-4 decision is kept out of the train
        # source like a held-out tool (none is pending today).
        saved = adapters.PENDING_TOOLS
        adapters.PENDING_TOOLS = frozenset({"newtool"})
        try:
            self.write([ev(1, "juice.lab.test", "n1"), ev(3, "mutillidae.lab.test", "n2")],
                       [window(1, 1, "newtool", "other_attack", "juice", "train", "attack"),
                        window(3, 3, "newtool", "other_attack", "mutillidae", "test", "attack")])
            recs, rep = self.read("attack", "train")
            self.assertEqual((recs, rep["runs"][RUN]["pending_tool"]), ([], 1))
            recs, _ = self.read("attack", "test")
            self.assertEqual(len(recs), 1)
        finally:
            adapters.PENDING_TOOLS = saved

    def test_unknown_tool_refused(self):
        self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "newtool", "sqli", "dvwa", "train", "attack")])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_host_must_match_window(self):
        # A dvwa request inside a mutillidae window (a tool that outlived its
        # window, or a vhost probe) is not labelled by that window.
        good = [ev(1, "mutillidae.lab.test", f"m{i}", ms=i) for i in range(100)]
        self.write(good + [ev(1, "dvwa.lab.test", "a1", ms=500)],
                   [window(1, 1, "ghauri", "sqli", "mutillidae", "test", "attack")])
        recs, rep = self.read("attack", "test")
        self.assertEqual(len(recs), 100)
        self.assertNotIn("a1", [r["id"].rsplit("/", 1)[1] for r in recs])
        self.assertEqual(rep["runs"][RUN]["host_mismatch"], 1)
        recs, _ = self.read("attack", "train")
        self.assertEqual(recs, [])

    def test_host_mismatch_share(self):
        # Many events for another host mean a wrong host in the sidecar.
        self.write([ev(1, "mutillidae.lab.test", "m1"), ev(1, "dvwa.lab.test", "a1", ms=500)],
                   [window(1, 1, "ghauri", "sqli", "mutillidae", "test", "attack")])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "test")

    def test_window_host_outside_source_hosts(self):
        # A driver that files a held-out application under train breaks the
        # run, whatever the sidecar says.
        w = window(1, 1, "ghauri", "sqli", "mutillidae", "train", "attack")
        self.write([ev(1, "mutillidae.lab.test", "m1")], [w])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_lab_commit_must_match_manifest(self):
        self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")],
                   commit="1" * 40)
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_failopen_needs_excluded_window(self):
        win = [window(1, 9, "nuclei", "sqli", "dvwa", "train", "attack")]
        self.write([ev(1, "dvwa.lab.test", "a1")], win, failopen=True)
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")
        self.write([ev(1, "dvwa.lab.test", "a1")], win, excluded=[(4, 6)], failopen=True)
        self.assertEqual(len(self.read("attack", "train")[0]), 1)
        self.write([ev(1, "dvwa.lab.test", "a1")], win)  # no fail-open check: empty is fine
        self.assertEqual(len(self.read("attack", "train")[0]), 1)

    def test_excluded_window_dropped(self):
        # Fail-open probes inside a driver window are dropped, not labelled.
        self.write([ev(1, "dvwa.lab.test", "a1"), ev(5, "dvwa.lab.test", "a2"), ev(9, "dvwa.lab.test", "a3")],
                   [window(1, 9, "nuclei", "sqli", "dvwa", "train", "attack")], excluded=[(4, 6)])
        recs, rep = self.read("attack", "train")
        self.assertEqual([r["id"].rsplit("/", 1)[1] for r in recs], ["a1", "a3"])
        self.assertEqual(rep["runs"][RUN]["excluded"], 1)

    def test_user_agent_pool_is_the_benign_labs(self):
        # Every replacement value is one the benign lab's personas send, so
        # no User-Agent value occurs only in attack data.
        spec = importlib.util.spec_from_file_location("labdata", REPO / "labs" / "benign" / "personas" / "labdata.py")
        labdata = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(labdata)
        self.assertEqual(adapters.LAB_USER_AGENTS, tuple(u.encode() for u in labdata.BROWSERS + labdata.MOBILE))

    def test_user_agent_replaced(self):
        self.write([ev(1, "dvwa.lab.test", "a1", ua="Fuzz Faster U Fool v2.3.0"),
                    ev(2, "dvwa.lab.test", "a2")],
                   [window(1, 2, "ffuf", "sqli", "dvwa", "train", "attack")])
        recs, rep = self.read("attack", "train")
        hdrs = [dict(records.request_parts(r)[2]) for r in recs]
        self.assertIn(hdrs[0][b"User-Agent"], adapters.LAB_USER_AGENTS)
        self.assertNotIn(b"User-Agent", hdrs[1])  # none added where there was none
        self.assertEqual(rep["runs"][RUN]["user_agent_replaced"], 1)

    def test_identical_requests_stay_identical(self):
        # Same method, target and body with different ids, times and tool
        # User-Agents: the records' requests are byte-identical, so dedup
        # (which keys on the request's fields) sees one request.
        a = ev(1, "dvwa.lab.test", "a1", ua="sqlmap/1.10")
        b = ev(2, "dvwa.lab.test", "a2", ua="Fuzz Faster U Fool v2.3.0")
        b["target"] = a["target"]
        self.write([a, b], [window(1, 2, "ffuf", "sqli", "dvwa", "train", "attack")])
        recs, _ = self.read("attack", "train")
        self.assertEqual(recs[0]["request"], recs[1]["request"])
        if extract is not None:
            keys = {dedup.key(extract.fields_of(r)[0]) for r in recs}
            self.assertEqual(len(keys), 1)
        self.assertEqual(adapters.lab_user_agent(b"GET", b"/x", b""), adapters.lab_user_agent(b"GET", b"/x", b""))

    def test_unlabelled_share(self):
        # 1 % in no window is tolerated; more fails the run.
        labelled = [ev(1, "dvwa.lab.test", f"a{i}", ms=i) for i in range(100)]
        win = [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")]
        self.write(labelled + [ev(20, "dvwa.lab.test", "u1")], win)
        recs, rep = self.read("attack", "train")
        self.assertEqual((len(recs), rep["runs"][RUN]["unlabelled"]), (100, 1))
        self.write(labelled + [ev(20, "dvwa.lab.test", "u1"), ev(21, "dvwa.lab.test", "u2")], win)
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_only_listed_runs(self):
        self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")])
        other = self.tmp / "recordings" / "attack" / "20261210T000000Z"
        other.mkdir()  # an old debugging run, not listed: never opened
        recs, rep = self.read("attack", "train")
        self.assertEqual(len(recs), 1)
        self.assertEqual(rep["unlisted_runs"], ["20261210T000000Z"])
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train", runs=(RUN, "20261209T000000Z"))
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train", runs=())

    def test_missing_sidecars_refused(self):
        for name in ("ground-truth.jsonl", "excluded-windows.jsonl", "lab-commit.txt"):
            self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")])
            (self.run_dir / name).unlink()
            with self.assertRaises(adapters.SourceError, msg=name):
                self.read("attack", "train")
        self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")],
                   commit="not-a-commit")
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_event_count_mismatch_refused(self):
        self.write([ev(1, "dvwa.lab.test", "a1")], [window(1, 1, "nuclei", "sqli", "dvwa", "train", "attack")],
                   event_count=2)
        with self.assertRaises(adapters.SourceError):
            self.read("attack", "train")

    def test_touching_windows_boundary_goes_to_later(self):
        # Windows may touch (end == next start); an event at that instant
        # belongs to the later window.
        self.write([ev(5, "dvwa.lab.test", "a1")],
                   [window(1, 5, "nuclei", "sqli", "dvwa", "train", "attack", ms_end=0),
                    window(5, 9, "commix", "cmdi", "dvwa", "train", "attack")])
        recs, _ = self.read("attack", "train")
        self.assertEqual([r["label"] for r in recs], ["cmdi"])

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


class DriverPlan(unittest.TestCase):
    """The attack-lab driver's plan, from `drive.py --dry-run` (nothing is sent)."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("drive", REPO / "labs" / "attack" / "driver" / "drive.py")
        cls.drive = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.drive)

        def refuse(*_a, **_k):
            raise AssertionError("the dry run tried to run a process or open a connection")

        # Anything that sends, logs in or starts a tool fails the dry run instead of happening.
        with unittest.mock.patch.object(subprocess, "run", refuse), \
                unittest.mock.patch.object(subprocess, "Popen", refuse), \
                unittest.mock.patch.object(urllib.request, "urlopen", refuse), \
                unittest.mock.patch.object(urllib.request, "build_opener", refuse), \
                unittest.mock.patch.object(socket, "create_connection", refuse), \
                unittest.mock.patch.object(socket.socket, "connect", refuse):
            cls.calls = cls.drive.dry_run()

    def test_commix_training_runs_never_reach_a_test_target(self):
        # More commix on the training targets (cmdi stability): every one on a train target, on that target's own
        # host, never Mutillidae or sink-test, whatever the label says.
        d = self.drive
        test_hosts = set(HOSTS["test"])
        self.assertGreater(len(d.COMMIX_TRAIN), 1)
        for target, u, _data in d.COMMIX_TRAIN:
            self.assertEqual(d.TARGETS[target][1], "train", target)
            host = u.split("/")[2]
            self.assertEqual(host, d.TARGETS[target][0], u)
            self.assertNotIn(host, test_hosts, u)
            self.assertNotIn(target, ("mutillidae", "sink-test"))
        commix = [(args[0], args[1], kw.get("data")) for tool, args, kw in self.calls if tool == "commix"]
        train = [c for c in commix if d.TARGETS[c[0]][1] == "train"]
        self.assertEqual(train, list(d.COMMIX_TRAIN))
        # Every commix call stays on its own target's host; the one test-target call is the Mutillidae run the test
        # set was recorded with, unchanged.
        for target, u, _data in commix:
            self.assertEqual(u.split("/")[2], d.TARGETS[target][0], u)
        self.assertEqual([c for c in commix if c not in train],
                         [("mutillidae", d.MUT["exec"],
                           "target_host=example.org&dns-lookup-php-submit-button=Lookup+DNS")])

    def test_dry_run_sends_nothing(self):
        # One round's plan: every invocation is recorded, none runs, and DVWA's login is not attempted.
        self.assertIn("commix", {tool for tool, _a, _k in self.calls})
        self.assertEqual(self.drive.dvwa_session.__name__, "dvwa_session")

    def test_commix_seed_values_are_not_benign_baseline_requests(self):
        # commix's first request repeats the seed unchanged; it must not share a dedup key with a baseline request.
        baseline = {path.format(w=w) for routes in self.drive.BENIGN.values() for path, _m, _b in routes
                    for w in self.drive.WORDS}
        baseline |= {b for routes in self.drive.BENIGN.values() for _p, _m, b in routes if b}
        for target, u, data in self.drive.COMMIX_TRAIN:
            if target == "sink":
                self.assertNotIn(u.split(".lab.test", 1)[1], baseline)
                self.assertNotIn(data, baseline)

    def test_test_sources_keep_their_own_runs(self):
        # A new lab run goes to training only; the held-out recording stays the one decision 0011 compares on.
        m = manifest.Manifest()
        for name in ("attack-lab-test", "attack-lab-benign-test"):
            self.assertEqual([r["run"] for r in m.source(name)["runs"]], ["20261211T115127Z"], name)
        self.assertIsNot(m.source("attack-lab-test")["runs"], m.source("attack-lab")["runs"])
        for name in ("attack-lab", "attack-lab-benign"):
            self.assertIn("20261218T073226Z", [r["run"] for r in m.source(name)["runs"]], name)


if __name__ == "__main__":
    unittest.main()
