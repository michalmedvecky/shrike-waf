"""Tests of the W10 pipeline (training/shrike_training), end to end on fixtures.

Run: scripts/check pipeline (builds the shrike_core module first). CPU
only, a few seconds; the data is synthetic and built in a temporary
directory (fixtures.py).
"""

import ast
import base64
import contextlib
import gzip
import hashlib
import io
import json
import pathlib
import random
import re
import shutil
import sys
import tempfile
import unittest
import unittest.mock
import zlib
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import fixtures  # noqa: E402
import shrike_core  # noqa: E402
from shrike_training import (  # noqa: E402
    adapters, attackfield, augment, bodies, cli, evaluate, extract, ingest, labels, placement, records, replay, split,
    stage, transforms,
    windows,
)
from shrike_training.manifest import Manifest, ManifestError  # noqa: E402

LAB_TRAIN_HOSTS = {"wp.lab.test", "git.lab.test", "wiki.lab.test", "todo.lab.test", "www.lab.test"}


def read(path):
    return list(records.read_jsonl_gz(path))


def hosts_by_id(work, source):
    """Record id -> Host of the request, from the ingest output (the normaliser skips Host)."""
    out = {}
    for r in read(work / "ingest" / f"{source}.jsonl.gz"):
        out[r["id"]] = adapters.host_of(*records.request_parts(r)[1:3])
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-pipeline-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.raw = self.tmp / "raw"
        self.work = self.tmp / "work"
        self.pin = fixtures.build_raw(self.raw)
        self.manifest_path = fixtures.manifest(self.tmp / "manifest.yaml", self.pin)

    def manifest(self, edit=None):
        if edit:
            fixtures.manifest(self.manifest_path, self.pin, edit)
        return Manifest(self.manifest_path)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([args[0], "--manifest", str(self.manifest_path), "--work", str(self.work), *args[1:]])
        return code, out.getvalue(), err.getvalue()


class EndToEnd(Base):
    def test_run_and_check(self):
        code, out, err = self.cli("run", "--raw", str(self.raw))
        self.assertEqual(code, 0, err)
        self.assertIn("extract windows: ", out)
        code, out, err = self.cli("check-split")
        self.assertEqual(code, 0, err)

        train = read(self.work / "split" / "train.jsonl.gz")
        validation = read(self.work / "split" / "validation.jsonl.gz")
        test = read(self.work / "split" / "test.jsonl.gz")
        self.assertTrue(train and validation and test)

        # Spec 10.4 by source name: Nextcloud only in test, test only Nextcloud.
        self.assertEqual({r["source"] for r in test}, {"benign-lab-test"})
        test_hosts = hosts_by_id(self.work, "benign-lab-test")
        self.assertEqual({test_hosts[r["id"]] for r in test}, {"cloud.lab.test"})
        self.assertEqual(set(test_hosts.values()), {"cloud.lab.test"})
        train_hosts = hosts_by_id(self.work, "benign-lab")
        self.assertEqual(set(train_hosts.values()), LAB_TRAIN_HOSTS)
        for r in train + validation:
            self.assertIn(r["source"], {"benign-lab", "payloadsallthethings"})
        # Payload lists carry their class; benign lab records are benign.
        labels = {r["label"] for r in train + validation if r["source"] == "payloadsallthethings"}
        self.assertLessEqual(labels, {"sqli", "xss", "traversal", "cmdi"})
        self.assertEqual({r["label"] for r in train + validation + test if r["source"] != "payloadsallthethings"}, {"benign"})
        # Groups never straddle train and validation.
        self.assertFalse({r["group"] for r in train} & {r["group"] for r in validation})

    def test_bench_set_is_the_benign_test_requests_from_ingest(self):
        """training/scripts/bench_set.py (the P4 set, dev-docs/bench.md): every benign
        test request, as ingest recorded it, by id; and its counts."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("bench_set", HERE.parent / "scripts" / "bench_set.py")
        bench_set = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bench_set)
        self.assertEqual(self.cli("run", "--raw", str(self.raw))[0], 0)
        before = {f: f.read_bytes() for f in self.work.rglob("*") if f.is_file()}
        out = self.tmp / "p4.jsonl"
        summary = bench_set.build(self.work, out, rate=100)
        self.assertEqual(before, {f: f.read_bytes() for f in self.work.rglob("*") if f.is_file()})
        test = [r for r in read(self.work / "split" / "test.jsonl.gz") if r["label"] == "benign"]
        self.assertTrue(test)
        ingested = {}
        for p in (self.work / "ingest").glob("*.jsonl.gz"):
            ingested.update({r["id"]: r["request"] for r in read(p) if "request" in r})
        lines = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual(lines, [ingested[r["id"]] for r in test])
        for req in lines:
            self.assertTrue({"method", "headers", "body_state"} <= set(req), req)
        scored = [(f["kind"], records.get_bytes(f, "decoded")) for r in test for f in r["fields"] if f["windows"][1]]
        self.assertEqual(summary["requests"], len(test))
        self.assertEqual(summary["scored_fields"], len(scored))
        self.assertEqual(summary["distinct_scored_values"], len(set(scored)))
        self.assertEqual(summary["one_pass_seconds"], len(test) / 100)
        # A split record whose request ingest does not hold is an error.
        path = self.work / "ingest" / f"{test[0]['source']}.jsonl.gz"
        kept = [r for r in read(path) if r["id"] != test[0]["id"]]
        with gzip.open(path, "wt", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in kept)
        with self.assertRaisesRegex(SystemExit, "no ingest request with this id"):
            bench_set.build(self.work, out)

    def test_client_addresses_never_reach_records(self):
        self.assertEqual(self.cli("run", "--raw", str(self.raw))[0], 0)
        for stage_name in ("ingest", "extract", "split", "augment"):
            for f in (self.work / stage_name).glob("*.jsonl.gz"):
                with gzip.open(f, "rt") as fh:
                    text = fh.read()
                self.assertNotIn("127.0.", text, f)
                self.assertNotIn('"client"', text, f)

    def test_ingest_routes_by_host_and_verifies(self):
        doc = ingest.run(self.manifest(), self.raw, self.work)
        rep = doc["report"]
        self.assertEqual(set(rep["sources"]), {"benign-lab", "benign-lab-test", "payloadsallthethings"})
        self.assertEqual(rep["not_read"]["stackexchange"], "no adapter yet")
        self.assertEqual(rep["not_read"]["sqlmap-payload-files"], "split none: never read")
        self.assertIn("live traffic", rep["not_read"]["live-capture"])
        run = rep["sources"]["benign-lab"]["runs"][fixtures.RUNS[0]]
        self.assertEqual(run["unlisted_hosts"], {fixtures.UNLISTED_HOST: fixtures.PERSONAS})
        self.assertEqual(run["no_host"], 2)  # no Host, and two Host headers
        self.assertGreater(run["other_source"], 0)
        pat = rep["sources"]["payloadsallthethings"]
        self.assertEqual(
            set(pat["files"]),
            {"SQL Injection/Intruder/fixture-sqli.txt", "XSS Injection/Intruders/fixture-xss.txt",
             "Directory Traversal/Intruder/fixture-traversal.txt", "Command Injection/Intruder/fixture-cmdi.txt"},
        )
        self.assertEqual(pat["files"]["SQL Injection/Intruder/fixture-sqli.txt"]["values"], 3)

    def test_ingest_records_what_it_read(self):
        doc = ingest.run(self.manifest(), self.raw, self.work)
        exports = doc["inputs"]["exports"]
        self.assertEqual(set(exports), set(fixtures.RUNS))
        for run in fixtures.RUNS:
            meta = json.loads((fixtures.export_dir(self.raw, run) / "manifest.json").read_text())
            self.assertEqual(exports[run]["sha256"], meta["data"]["sha256"])
            self.assertEqual(exports[run]["event_count"], meta["event_count"])
            self.assertEqual(exports[run]["instance"], "fixture")
        self.assertEqual(doc["inputs"]["commits"], {"payloadsallthethings": self.pin})

    def test_personas_are_numbered_per_run(self):
        ingest.run(self.manifest(), self.raw, self.work)
        for source in ("benign-lab", "benign-lab-test"):
            groups = {r["group"] for r in read(self.work / "ingest" / f"{source}.jsonl.gz")}
            for g in groups:
                run, persona = g.split("/")
                self.assertIn(run, fixtures.RUNS)
                self.assertRegex(persona, r"^p[0-9]+$")
        # Numbered over all events before routing, so both sources agree:
        # persona 1 is the first client in each run, in both sources.
        lab = {r["group"] for r in read(self.work / "ingest" / "benign-lab.jsonl.gz")}
        test = {r["group"] for r in read(self.work / "ingest" / "benign-lab-test.jsonl.gz")}
        self.assertEqual({g for g in test}, {f"{run}/p{i}" for run in fixtures.RUNS for i in range(fixtures.PERSONAS)})
        self.assertLessEqual(test, lab)

    def test_ingest_record_details(self):
        ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])
        recs = read(self.work / "ingest" / "benign-lab.jsonl.gz")
        by_target = {}
        for r in recs:
            method, target, headers, body, state = records.request_parts(r)
            by_target.setdefault(target, (headers, body, state))
            self.assertEqual(r["licence"], "own")
        self.assertIn(b"/caf\xe9", by_target)
        headers, body, state = by_target[b"/upload"]
        self.assertEqual((body, state), (b"partial upload", "truncated"))
        post = next(v for t, v in by_target.items() if t.startswith(b"/api/items/"))
        self.assertIn((b"Authorization", b"__redacted_41__"), post[0])
        self.assertEqual(post[2], "complete")

    def test_extract_deduplicates(self):
        ingest.run(self.manifest(), self.raw, self.work)
        doc = extract.run(self.manifest(), self.work)
        lab = doc["report"]["sources"]["benign-lab"]
        # Every GET was sent twice with a different session token.
        self.assertGreater(lab["duplicates"], 0)
        self.assertEqual(lab["written"] + lab["duplicates"], lab["records"])
        keys = [r["dedup_key"] for r in read(self.work / "extract" / "benign-lab.jsonl.gz")]
        self.assertEqual(len(keys), len(set(keys)))

    def test_value_records_are_decoded_as_query_values(self):
        ingest.run(self.manifest(), self.raw, self.work, ["payloadsallthethings"])
        extract.run(self.manifest(), self.work)
        decoded = {r["fields"][0]["decoded"] for r in read(self.work / "extract" / "payloadsallthethings.jsonl.gz")}
        self.assertIn("../../etc/passwd", decoded)  # from ..%2f..%2fetc%2fpasswd
        self.assertTrue(all(len(r["fields"]) == 1 and r["fields"][0]["kind"] == "query"
                            for r in read(self.work / "extract" / "payloadsallthethings.jsonl.gz")))


class Windows(Base):
    """Prefilter and windowing through shrike_core.tokens (spec 9.1 steps 2 and 4)."""

    def run_all(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        doc = extract.run(m, self.work)
        split.run(m, self.work, "public", 40)
        return m, doc

    def test_extract_stores_exactly_what_shrike_core_returns(self):
        _, doc = self.run_all()
        self.assertEqual(doc["report"]["shrike_core"]["prefilter_version"], shrike_core.PREFILTER_VERSION)
        self.assertEqual(doc["report"]["shrike_core"]["normaliser_version"], shrike_core.NORMALISER_VERSION)
        for d, name in (("extract", "benign-lab"), ("extract", "payloadsallthethings"), ("split", "train"), ("split", "test")):
            path = self.work / d / f"{name}.jsonl.gz"
            table = windows.read_table(windows.table_path(path))
            cleared = scored = 0
            for rec in read(path):
                total = 0
                for f, (kind, _name, decoded) in zip(rec["fields"], windows.fields_of_record(rec)):
                    want = shrike_core.tokens(kind, decoded)
                    self.assertEqual(windows.rows(table, f["windows"]), want, (path, rec["id"], kind))
                    self.assertEqual(f["windows"][1] == 0, shrike_core.prefilter_clears(kind, decoded))
                    cleared += f["windows"][1] == 0
                    scored += f["windows"][1] > 0
                    total += f["windows"][1]
                self.assertEqual(rec["windows"], total)
            self.assertGreater(scored, 0, path)
            if name in ("benign-lab", "train"):
                self.assertGreater(cleared, 0, path)  # plain values such as the persona number
            self.assertEqual(windows.check_file(path), [])

    def test_repeated_values_share_rows(self):
        _, doc = self.run_all()
        lab = doc["report"]["sources"]["benign-lab"]
        # The user agents and Content-Type repeat across requests: one set of rows each.
        self.assertLess(lab["table_rows"], lab["windows"])
        refs = {}
        for rec in read(self.work / "extract" / "benign-lab.jsonl.gz"):
            for f, (kind, _name, decoded) in zip(rec["fields"], windows.fields_of_record(rec)):
                if f["windows"][1]:
                    refs.setdefault((kind, decoded), set()).add(tuple(f["windows"]))
        self.assertTrue(all(len(r) == 1 for r in refs.values()))
        self.assertEqual(len({r for rs in refs.values() for r in rs}), len(refs))

    def test_payload_fields(self):
        self.run_all()
        for rec in read(self.work / "extract" / "payloadsallthethings.jsonl.gz"):
            self.assertEqual(rec["payload_fields"], [0])
        for rec in read(self.work / "extract" / "benign-lab.jsonl.gz"):
            self.assertIsNone(rec["payload_fields"])

    def test_long_values_are_windowed_by_shrike_core(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        path = self.work / "ingest" / "payloadsallthethings.jsonl.gz"
        recs = read(path)
        long_value = b"' union select " + b"a," * 1500 + b"b--"
        recs.append(records.value_record(id="payloadsallthethings/long", source="payloadsallthethings", licence="MIT",
                                         label="sqli", group="payloadsallthethings/long", value=long_value))
        records.write_jsonl_gz(path, recs)
        ing = json.loads((self.work / "ingest" / "stage.json").read_text())
        stage.write_stage(self.work, "ingest", m, ing["inputs"], ing["report"])
        doc = extract.run(m, self.work)
        rec = next(r for r in read(self.work / "extract" / "payloadsallthethings.jsonl.gz") if r["id"].endswith("/long"))
        self.assertEqual(rec["windows"], shrike_core.MAX_WINDOWS_PER_FIELD)
        self.assertEqual(doc["report"]["sources"]["payloadsallthethings"]["max_windows_per_record"],
                         shrike_core.MAX_WINDOWS_PER_FIELD)

    def test_split_refuses_another_shrike_core(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        doc = extract.run(m, self.work)
        doc["report"]["shrike_core"]["normaliser_version"] += 1
        stage.write_stage(self.work, "extract", m, doc["inputs"], doc["report"])
        with self.assertRaisesRegex(stage.StageError, "ran with shrike_core normaliser .* prefilter"):
            split.run(m, self.work)
        doc["report"]["shrike_core"]["normaliser_version"] -= 1
        doc["report"]["shrike_core"]["prefilter_version"] = max(shrike_core.PREFILTER_VERSIONS) + 1
        stage.write_stage(self.work, "extract", m, doc["inputs"], doc["report"])
        with self.assertRaisesRegex(stage.StageError, "prefilter version .* is not supported"):
            split.run(m, self.work)

    def test_prefilter_version_is_chosen_at_extract_and_inherited(self):
        # Issue #114: a run of version 1 and one of version 2 from the same data.
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        with self.assertRaisesRegex(stage.StageError, "prefilter version 0 is not supported"):
            extract.run(m, self.work, 0)
        cleared = {}
        for version in shrike_core.PREFILTER_VERSIONS:
            doc = extract.run(m, self.work, version)
            self.assertEqual(doc["report"]["shrike_core"]["prefilter_version"], version)
            sp = split.run(m, self.work, "public", 40)
            self.assertEqual(sp["shrike_core"]["prefilter_version"], version)
            self.assertEqual(split.check(m, self.work), [])
            cleared[version] = 0
            for d, name in (("extract", "benign-lab"), ("split", "train")):
                path = self.work / d / f"{name}.jsonl.gz"
                table = windows.read_table(windows.table_path(path))
                for rec in read(path):
                    for f, (kind, _name, decoded) in zip(rec["fields"], windows.fields_of_record(rec)):
                        self.assertEqual(windows.rows(table, f["windows"]),
                                         shrike_core.tokens(kind, decoded, version), (path, rec["id"], kind))
                        cleared[version] += kind == "path" and f["windows"][1] == 0
        # Version 1 never clears a path with a slash; version 2 clears the plain ones.
        self.assertEqual(cleared[1], 0)
        self.assertGreater(cleared[2], 0)

    def test_check_catches_bad_window_references(self):
        m, _ = self.run_all()
        path = self.work / "split" / "train.jsonl.gz"
        train = read(path)
        rec = next(r for r in train if any(f["windows"][1] for f in r["fields"]))
        f = next(f for f in rec["fields"] if f["windows"][1])
        f["windows"] = [10_000, f["windows"][1]]
        records.write_jsonl_gz(path, train)
        stage.write_stage(self.work, "split", m, {}, json.loads((self.work / "split" / "stage.json").read_text())["report"])
        self.assertTrue(any("outside the table" in e for e in split.check(m, self.work)))

    def test_check_reports_malformed_input_instead_of_crashing(self):
        self.run_all()
        path = self.work / "split" / "train.jsonl.gz"
        train = read(path)
        scored = [r for r in train if any(f["windows"][1] for f in r["fields"])]
        cleared = next(r for r in train if any(f["windows"][1] == 0 for f in r["fields"]))
        next(f for f in scored[0]["fields"] if f["windows"][1])["kind"] = "no_such_kind"
        del scored[1]["windows"]
        next(f for f in cleared["fields"] if f["windows"][1] == 0)["windows"] = [5, 0]
        records.write_jsonl_gz(path, train)
        errors = windows.check_file(path)
        self.assertTrue(any("unknown kind 'no_such_kind'" in e for e in errors), errors)
        self.assertTrue(any("malformed (KeyError" in e for e in errors), errors)
        self.assertTrue(any("must be [0, 0]" in e for e in errors), errors)
        # A truncated table is an error line too.
        table = windows.table_path(path)
        table.write_bytes(table.read_bytes()[:-20])
        self.assertTrue(windows.check_file(path)[0].startswith("train.jsonl.gz: token table unreadable"))
        self.assertEqual(len(windows.check_file(path, limit=1)), 1)

    def test_first_tokens_streams_the_class_tokens(self):
        self.run_all()
        path = self.work / "split" / "train.jsonl.gz"
        table = windows.read_table(windows.table_path(path))
        first = windows.first_tokens(windows.table_path(path))
        self.assertEqual(list(first), list(table[::shrike_core.SEQUENCE_LENGTH]))

    def test_split_refuses_another_module_build(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        doc = extract.run(m, self.work)
        self.assertEqual(doc["report"]["shrike_core"]["module_sha256"], stage.sha256_file(shrike_core.__file__))
        doc["report"]["shrike_core"]["module_sha256"] = "0" * 64
        stage.write_stage(self.work, "extract", m, doc["inputs"], doc["report"])
        with self.assertRaisesRegex(stage.StageError, "another module build"):
            split.run(m, self.work)


def assert_rows_match(case, path):
    """Every field's stored rows are exactly shrike_core.tokens of its value."""
    table = windows.read_table(windows.table_path(path))
    for rec in read(path):
        for f, (kind, _name, decoded) in zip(rec["fields"], windows.fields_of_record(rec)):
            case.assertEqual(windows.rows(table, f["windows"]), shrike_core.tokens(kind, decoded), (path, rec["id"]))
    case.assertEqual(windows.check_file(path), [])


class Augment(Base):
    TRAINING = {t.name for t in transforms.TRAINING} | {"plain"}
    EVASION = {t.name for t in transforms.EVASION}

    def run_all(self, m=None):
        m = m or self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        split.run(m, self.work, "public", 40)
        return m, augment.run(m, self.work)

    def test_train_variants(self):
        m, rep = self.run_all()
        self.assertEqual(sorted(p.name for p in (self.work / "augment").iterdir()),
                         ["body-probes.jsonl.gz", "stage.json", "test-evasion.jsonl.gz", "test-evasion.tokens.gz", "train.jsonl.gz", "train.tokens.gz"])
        train = read(self.work / "augment" / "train.jsonl.gz")
        split_train = read(self.work / "split" / "train.jsonl.gz")
        originals = [r for r in train if "augment" not in r]
        self.assertEqual([r["id"] for r in originals], [r["id"] for r in split_train])
        variants = [r for r in train if "augment" in r]
        self.assertEqual(len(variants), rep["train"]["variants"])
        # Payloads in generated files have tests of their own (BinaryBodies).
        in_files = [v for v in variants if v["augment"]["placement"] == bodies.PLACEMENT]
        self.assertEqual(variants[len(variants) - len(in_files):], in_files, "after every other record")
        self.assertEqual(len(in_files), sum(c["records"] for c in rep["train"]["in_files"].values()))
        variants = variants[:len(variants) - len(in_files)]
        self.assertGreater(len(variants), 0)
        attacks = {r["id"]: r for r in split_train if r["label"] != "benign"}
        for v in variants:
            a = v["augment"]
            self.assertIn(a["of"], attacks)
            self.assertIn(a["transform"], self.TRAINING)
            self.assertIn(a["placement"], placement.PLACEMENTS)
            orig = attacks[a["of"]]
            for key in ("source", "licence", "label", "group"):
                self.assertEqual(v[key], orig[key])
            (i,) = v["payload_fields"]
            self.assertEqual(v["fields"][i]["kind"], a["placement"])
            if a["transform"] == "sql_comments":
                self.assertEqual(v["label"], "sqli")
        # Every payload as it is at every placement, unless it collapsed into a duplicate.
        plain = {(v["augment"]["of"], v["augment"]["placement"]) for v in variants if v["augment"]["transform"] == "plain"}
        self.assertGreaterEqual(len(plain) + rep["train"]["dropped_duplicate"], len(attacks) * len(placement.PLACEMENTS))
        self.assertEqual(set(rep["train"]["by_placement"]) - {bodies.PLACEMENT}, set(placement.PLACEMENTS))
        self.assertLessEqual(set(rep["train"]["by_transform"]), self.TRAINING)
        self.assertFalse(any(v["label"] == "benign" for v in variants))
        self.assertEqual(augment.check(m, self.work), [])
        assert_rows_match(self, self.work / "augment" / "train.jsonl.gz")

    def test_over_encoded_reaches_the_model_and_url_encoding_does_not(self):
        _, rep = self.run_all()
        self.assertNotIn("url", rep["train"]["by_transform"])
        self.assertGreater(rep["train"]["by_transform"].get("over_encoded", 0), 0)
        for v in read(self.work / "augment" / "train.jsonl.gz"):
            if v.get("augment", {}).get("transform") == "over_encoded":
                # Four rounds, the normaliser decodes three: one %XX stays visible (C5 G4).
                self.assertTrue(v["partial_parse"], v["id"])
                self.assertIn(b"%", augment.payload_of(v))

    def test_path_variants_are_compared_without_their_prefix(self):
        self.run_all()
        raw = augment._raw_values(self.work, ["payloadsallthethings"])
        n = 0
        for v in read(self.work / "augment" / "train.jsonl.gz"):
            a = v.get("augment", {})
            if a.get("transform") == "plain":
                payload, _ = raw[a["of"]]
                self.assertEqual(augment.payload_of(v), shrike_core.decode("query", payload), v["id"])
                n += a["placement"] == "path"
        self.assertGreater(n, 0)

    def test_deterministic(self):
        m, _ = self.run_all()
        first = {p.name: p.read_bytes() for p in (self.work / "augment").iterdir()}
        augment.run(m, self.work)
        self.assertEqual(first, {p.name: p.read_bytes() for p in (self.work / "augment").iterdir()})
        # One golden value, so a change of CPython's random module shows up here.
        rng = augment._rng("payloadsallthethings/x.txt:1", "case/transform")
        self.assertEqual(transforms.TRAINING[1](b"union select", rng), b"uNIoN SElEcT")

    def test_evasion_subset_from_test_attacks_only(self):
        m = self.manifest(lambda s: s["payloadsallthethings"].update(split="test", public_model=False))
        _, rep = self.run_all(m)
        # No attack in train now, so no training variant; the evasion subset holds the payloads.
        self.assertEqual(rep["train"]["variants"], 0)
        evasion = read(self.work / "augment" / "test-evasion.jsonl.gz")
        self.assertEqual(len(evasion), rep["test_evasion"]["records"])
        self.assertGreater(len(evasion), 0)
        self.assertEqual({v["augment"]["transform"] for v in evasion}, self.EVASION)
        self.assertEqual(set(rep["test_evasion"]["by_transform"]), self.EVASION)
        test_ids = {r["id"] for r in read(self.work / "split" / "test.jsonl.gz")}
        for v in evasion:
            self.assertEqual(v["source"], "payloadsallthethings")
            self.assertIn(v["augment"]["of"], test_ids)
            if v["augment"]["transform"] == "sql_versioned_comments":
                self.assertEqual(v["label"], "sqli")
        self.assertEqual(augment.check(m, self.work), [])
        assert_rows_match(self, self.work / "augment" / "test-evasion.jsonl.gz")
        # Provenance: an evasion record that claims a train record, or another label.
        path = self.work / "augment" / "test-evasion.jsonl.gz"
        evasion[0]["augment"]["of"] = "benign-lab/none"
        evasion[1]["label"] = "benign" if evasion[1]["label"] != "benign" else "sqli"
        records.write_jsonl_gz(path, evasion)
        errors = augment.check_files(m, self.work, "public")
        self.assertTrue(any("which is not an attack value record of this split" in e for e in errors), errors)
        self.assertTrue(any("source, label or group differ" in e for e in errors), errors)

    def test_payloads_of_validation_and_test_attacks_never_reach_train(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        split.run(m, self.work, "public", 40)
        # A validation attack whose field is the payload of a training record, in another location.
        train = read(self.work / "split" / "train.jsonl.gz")
        victim = next(r for r in train if r["label"] == "sqli")
        payload = records.get_bytes(victim["fields"][0], "decoded")
        path = self.work / "split" / "validation.jsonl.gz"
        twin = dict(victim, id="elsewhere/1", group="elsewhere", dedup_key="0" * 32, payload_fields=None,
                    fields=[records.put_bytes({"kind": "header", "name": "Referer", "windows": [0, 0]}, "decoded", payload)])
        records.write_jsonl_gz(path, read(path) + [twin])
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        stage.write_stage(self.work, "split", m, doc["inputs"], doc["report"])
        rep = augment.run(m, self.work)
        # The original is not copied, and none of its variants is made.
        self.assertEqual(rep["train"]["dropped_originals_payload_overlap"], 1)
        folded = augment.payload_hash(payload)
        out = read(self.work / "augment" / "train.jsonl.gz")
        self.assertNotIn(victim["id"], {r["id"] for r in out})
        for v in out:
            if "augment" in v or augment.is_attack_value(v):
                self.assertNotEqual(augment.payload_hash(augment.payload_of(v)), folded)

    def test_check_catches_list_split_and_provenance_violations(self):
        m, _ = self.run_all()
        path = self.work / "augment" / "train.jsonl.gz"
        train = read(path)
        variants = [r for r in train if "augment" in r]
        variants[0]["augment"]["transform"] = "fullwidth"
        variants[1]["augment"]["of"] = "payloadsallthethings/nothing:1"
        variants[2]["group"] = "another"
        test = read(self.work / "split" / "test.jsonl.gz")
        records.write_jsonl_gz(path, train + test[:1])
        errors = augment.check_files(m, self.work, "public")
        self.assertTrue(any("fullwidth is not in the training list" in e for e in errors), errors)
        self.assertTrue(any("may not reach train" in e for e in errors), errors)
        self.assertTrue(any("also occurs in validation or test" in e for e in errors), errors)
        self.assertTrue(any("which is not an attack value record of this split" in e for e in errors), errors)
        self.assertTrue(any("source, label or group differ" in e for e in errors), errors)
        self.assertTrue(any("id does not match its provenance" in e for e in errors), errors)

    def test_augment_refuses_a_stale_chain(self):
        m, _ = self.run_all()
        # A different extract (rerunning the same one gives byte-identical files).
        ingest.run(m, self.raw, self.work, ["benign-lab", "payloadsallthethings"])
        extract.run(m, self.work)
        with self.assertRaisesRegex(stage.StageError, "extract/stage.json changed since the split stage"):
            augment.run(m, self.work)
        code, _, err = self.cli("check-augment")
        self.assertEqual(code, 1)


class Transforms(unittest.TestCase):
    def test_lists_are_disjoint(self):
        self.assertEqual(transforms.check_lists(), [])
        self.assertFalse({t.name for t in transforms.TRAINING} & {t.name for t in transforms.EVASION})
        self.assertFalse({t.family for t in transforms.TRAINING} & {t.family for t in transforms.EVASION})

    def test_fullwidth_is_undone_by_the_normaliser(self):
        """Decision 0021: fullwidth reaches the model as the plain payload, and the check holds C5 to it."""
        fullwidth, = [t for t in transforms.EVASION if t.name == "fullwidth"]
        self.assertTrue(fullwidth.undone)
        for p in [p for _label, p in transforms.PROBES] + [b"a+b%41"]:
            self.assertEqual(shrike_core.decode("query", fullwidth(p, random.Random(0))), p)
        # A transform marked undone that the normaliser does not undo is an error.
        fake = transforms.Transform("fake_undone", "fake-family", lambda p, _r: p + b"!", undone=True)
        errors = transforms.check_lists(evasion=transforms.EVASION + (fake,))
        self.assertTrue(any("fake_undone is marked as undone" in e for e in errors), errors)

    def test_check_lists_catches_overlap(self):
        over = transforms.TRAINING[0]
        same_family = transforms.Transform("five_rounds", over.family, lambda p, r: transforms.percent_encode(p, 5))
        errors = transforms.check_lists(evasion=transforms.EVASION + (same_family,))
        self.assertTrue(any("families in both" in e for e in errors), errors)
        # Another family name does not hide the same obfuscation: the outputs give it away.
        renamed = transforms.Transform("percent", "percent-again", over.fn)
        errors = transforms.check_lists(evasion=transforms.EVASION + (renamed,))
        self.assertTrue(any("evasion transform percent gives" in e for e in errors), errors)
        self.assertTrue(any("names repeat" in e for e in transforms.check_lists(evasion=(over,))))

    def test_normaliser_undoes_one_to_three_rounds_of_url_encoding(self):
        # Spec 10.2's URL and double URL encoding are met by the normaliser (C5), not by variants;
        # if this fails, C5 changed and url/double_url variants are needed again.
        for _label, p in transforms.PROBES:
            self.assertTrue(transforms.normaliser_undoes_url_encoding(p), p)
            self.assertIn(b"%", shrike_core.decode("query", transforms.percent_encode(p, 4)), p)

    def test_transforms_are_deterministic_and_change_probes(self):
        import random
        for t in transforms.TRAINING + transforms.EVASION:
            changed = applicable = 0
            for label, p in transforms.PROBES:
                if not t.applies(label):
                    continue
                applicable += 1
                a, b = t(p, random.Random(3)), t(p, random.Random(3))
                self.assertEqual(a, b, t.name)
                changed += a != p
                if t in transforms.EVASION:
                    # The disjointness check compares outputs, so it needs every probe changed.
                    self.assertNotEqual(a, p, (t.name, p))
            self.assertGreater(changed, applicable // 2, t.name)

    def test_examples(self):
        import random
        by = {t.name: t for t in transforms.TRAINING + transforms.EVASION}
        rng = random.Random(0)
        self.assertEqual(by["over_encoded"](b"'1", rng), b"%25252527" + b"1")
        self.assertEqual(by["sql_comments"](b"1  union select", rng), b"1/**/union/**/select")
        self.assertEqual(by["unicode_escape"](b"<a>", rng), b"\\u003ca\\u003e")
        self.assertEqual(by["sql_versioned_comments"](b"1 UNION select x", rng), b"1 /*!50000UNION*/ /*!50000select*/ x")
        self.assertEqual(by["html_entities"](b"<a>", rng), b"&#60;a&#62;")
        self.assertEqual(by["overlong_utf8"](b"/.", rng), b"\xc0\xaf\xc0\xae")
        self.assertEqual(by["fullwidth"](b"<a ", rng), "＜ａ ".encode())
        self.assertFalse(by["sql_comments"].applies("xss"))
        self.assertFalse(by["sql_versioned_comments"].applies("xss"))


class Placement(unittest.TestCase):
    PAYLOADS = tuple(p for _label, p in transforms.PROBES) + (
        b"a&b=c#d+e;f,g\"h\\i?j k",
        b"line\r\nInjected: header\x00",
        b"..%2f..%2fetc%2fpasswd",
        b"caf\xc3\xa9 \xff\xfe",
        b'{"nested": [1, 2]}',
        b"   padded   ",
        b"\tleading tab",
        b"1+union+select+1",
        b"a%2Bb",
    )

    def test_payload_decodes_as_in_extract_in_every_placement(self):
        import random
        for kind in placement.PLACEMENTS:
            for p in self.PAYLOADS:
                with self.subTest(kind=kind, payload=p):
                    method, target, headers, body, state, (fk, fn, offset) = placement.place(
                        kind, placement.canonical(p), random.Random(1))
                    fields, partial = shrike_core.normalise(method, target, headers, body, state)
                    hits = [f for f in fields if f[0] == fk and f[1] == fn]
                    self.assertEqual(len(hits), 1, fields)
                    self.assertFalse(partial)
                    # Exactly what extract makes of the payload: a query value (C5).
                    got = hits[0][3]
                    self.assertEqual(got[offset:], shrike_core.decode("query", p))
                    self.assertEqual(offset == 0, kind != "path")
                    if kind == "path":
                        self.assertIn(got[:offset], placement.PATH_PREFIXES)

    def test_header_value_has_no_surrounding_whitespace(self):
        import random
        for p in (b"   padded   ", b"\tleading tab", b" "):
            _m, _t, headers, *_ = placement.place("header", p, random.Random(1))
            value = headers[1][1]
            self.assertEqual(value, value.strip(b" \t"), value)

    def test_placement_is_deterministic(self):
        import random
        for kind in placement.PLACEMENTS:
            self.assertEqual(placement.place(kind, b"x y", random.Random(5)), placement.place(kind, b"x y", random.Random(5)))
        with self.assertRaises(ValueError):
            placement.place("query_name", b"x", random.Random(0))


class Refusals(Base):
    def test_ingest_refuses_sources_by_name(self):
        m = self.manifest()
        for name, msg in (("sqlmap-payload-files", "split none"), ("live-capture", "live traffic"),
                          ("stackexchange", "no adapter")):
            with self.subTest(name), self.assertRaisesRegex(ingest.IngestError, msg):
                ingest.run(m, self.raw, self.work, [name])
        with self.assertRaisesRegex(ManifestError, "not in"):
            ingest.run(m, self.raw, self.work, ["not-a-source"])

    def test_export_hash_mismatch(self):
        data = fixtures.export_dir(self.raw, fixtures.RUNS[1]) / "events.jsonl.gz"
        data.write_bytes(data.read_bytes() + b"\0")
        with self.assertRaisesRegex(adapters.SourceError, "does not match the export manifest"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])
        self.assertFalse((self.work / "ingest" / "benign-lab.jsonl.gz").exists())

    def test_export_event_count_mismatch(self):
        meta_path = fixtures.export_dir(self.raw, fixtures.RUNS[0]) / "manifest.json"
        meta = json.loads(meta_path.read_text())
        meta["event_count"] += 1
        meta["redaction"]["unredacted_count"] += 1
        meta_path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(adapters.SourceError, "the export manifest says"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_redacted_export_is_refused(self):
        meta_path = fixtures.export_dir(self.raw, fixtures.RUNS[0]) / "manifest.json"
        meta = json.loads(meta_path.read_text())
        meta["redaction"]["unredacted_count"] -= 1
        meta_path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(adapters.SourceError, "not one"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_bad_absolute_target_names_run_and_line(self):
        run = fixtures.export_dir(self.raw, fixtures.RUNS[0])
        evs = fixtures.events(fixtures.RUNS[0])
        evs[3]["target"] = "http://[bad/x"
        shutil.rmtree(run)
        fixtures.write_export(run, evs)
        with self.assertRaisesRegex(adapters.SourceError, f"{fixtures.RUNS[0]}: event on line 4 is malformed"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_export_outside_export_dir_is_refused(self):
        # scripts/infra run benign uploads the export to <run>/export/; an
        # export lying directly in <run>/ is not read.
        run = self.raw / "recordings" / "benign" / fixtures.RUNS[0]
        for f in fixtures.export_dir(self.raw, fixtures.RUNS[0]).iterdir():
            f.rename(run / f.name)
        fixtures.export_dir(self.raw, fixtures.RUNS[0]).rmdir()
        with self.assertRaisesRegex(adapters.SourceError, "export/manifest.json is missing"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_export_unknown_format_version(self):
        meta_path = fixtures.export_dir(self.raw, fixtures.RUNS[0]) / "manifest.json"
        meta = json.loads(meta_path.read_text())
        meta["format_version"] = 2
        meta_path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(adapters.SourceError, "not one this pipeline reads"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_git_pin_must_exist(self):
        def edit(s):
            p = s["payloadsallthethings"]
            p["licence_url"] = p["licence_url"].replace(p["pin"], "f" * 40)
            p["pin"] = "f" * 40

        with self.assertRaisesRegex(adapters.SourceError, "cat-file"):
            ingest.run(self.manifest(edit), self.raw, self.work, ["payloadsallthethings"])

    def test_git_reads_the_pinned_commit_not_the_working_tree(self):
        f = self.raw / "sources" / "payloadsallthethings" / "SQL Injection" / "Intruder" / "fixture-sqli.txt"
        f.write_text("changed in the working tree\n")
        ingest.run(self.manifest(), self.raw, self.work, ["payloadsallthethings"])
        values = {records.get_bytes(r["value"], "bytes") for r in read(self.work / "ingest" / "payloadsallthethings.jsonl.gz")}
        self.assertNotIn(b"changed in the working tree", values)
        self.assertIn(b"admin'--", values)

    def test_manifest_change_between_stages(self):
        ingest.run(self.manifest(), self.raw, self.work)
        changed = self.manifest(lambda s: s["benign-lab"].update(description="Changed."))
        with self.assertRaisesRegex(stage.StageError, "changed since the ingest stage"):
            extract.run(changed, self.work)

    def test_rerun_of_an_earlier_stage_is_detected(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        ingest.run(m, self.raw, self.work, ["benign-lab"])  # a different ingest
        with self.assertRaisesRegex(stage.StageError, "ingest/stage.json changed since the extract stage"):
            split.run(m, self.work)

    def test_tampered_stage_output(self):
        ingest.run(self.manifest(), self.raw, self.work)
        out = self.work / "ingest" / "benign-lab.jsonl.gz"
        out.write_bytes(out.read_bytes()[:-1])
        with self.assertRaisesRegex(stage.StageError, "does not match its hash"):
            extract.run(self.manifest(), self.work)


class SplitRules(Base):
    def run_all(self, m, line="public"):
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        return split.run(m, self.work, line, 40)

    def test_public_line_uses_only_public_model_sources(self):
        m = self.manifest(lambda s: s["benign-lab"].update(public_model=False))
        rep = self.run_all(m, "public")
        self.assertGreater(rep["excluded_by_line"]["benign-lab"], 0)
        sources = {r["source"] for s in ("train", "validation") for r in read(self.work / "split" / f"{s}.jsonl.gz")}
        self.assertEqual(sources, {"payloadsallthethings"})
        rep = split.run(m, self.work, "private", 40)
        sources = {r["source"] for s in ("train", "validation") for r in read(self.work / "split" / f"{s}.jsonl.gz")}
        self.assertEqual(sources, {"payloadsallthethings", "benign-lab"})

    def test_overlap_with_training_is_removed_from_test(self):
        m = self.manifest()
        before = self.run_all(m)["splits"]["test"]["dropped_overlap"]
        # The normaliser skips Host, so requests that differ only by host
        # already collapse; give one more test record the dedup key of a training record.
        test = read(self.work / "extract" / "benign-lab-test.jsonl.gz")
        train_key = next(r["dedup_key"] for r in read(self.work / "split" / "train.jsonl.gz") if r["source"] == "benign-lab")
        kept = {r["dedup_key"] for r in read(self.work / "split" / "test.jsonl.gz")}
        i = next(i for i, r in enumerate(test) if r["dedup_key"] in kept)
        test[i]["dedup_key"] = train_key
        records.write_jsonl_gz(self.work / "extract" / "benign-lab-test.jsonl.gz", test)
        stage.write_stage(self.work, "extract", m, {}, json.loads((self.work / "extract" / "stage.json").read_text())["report"])
        rep = split.run(m, self.work, "public", 40)
        self.assertEqual(rep["splits"]["test"]["dropped_overlap"], before + 1)
        self.assertNotIn(train_key, {r["dedup_key"] for r in read(self.work / "split" / "test.jsonl.gz")})

    def test_failed_check_leaves_no_finished_split(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        # A record claiming a test source inside an auto source's file: split
        # routes by file, the check reads the record's source and must fail.
        path = self.work / "extract" / "benign-lab.jsonl.gz"
        lab = read(path)
        lab[0]["source"] = "benign-lab-test"
        records.write_jsonl_gz(path, lab)
        stage.write_stage(self.work, "extract", m, {}, json.loads((self.work / "extract" / "stage.json").read_text())["report"])
        with self.assertRaisesRegex(stage.StageError, "split check failed"):
            split.run(m, self.work)
        with self.assertRaisesRegex(stage.StageError, "stage.json is missing"):
            stage.read_stage(self.work, "split", m)

    def test_label_conflicts_are_counted(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        path = self.work / "extract" / "benign-lab.jsonl.gz"
        lab = read(path)
        twin = dict(lab[0], id=lab[0]["id"] + "-twin", label="sqli")
        records.write_jsonl_gz(path, lab + [twin])
        stage.write_stage(self.work, "extract", m, {}, json.loads((self.work / "extract" / "stage.json").read_text())["report"])
        rep = split.run(m, self.work)
        conflicts = sum(r["label_conflicts"] for r in rep["splits"].values())
        self.assertEqual(conflicts, 1)

    def test_check_catches_test_data_in_training(self):
        m = self.manifest()
        self.run_all(m)
        self.assertEqual(split.check(m, self.work), [])
        test = read(self.work / "split" / "test.jsonl.gz")
        train = read(self.work / "split" / "train.jsonl.gz")
        records.write_jsonl_gz(self.work / "split" / "train.jsonl.gz", train + test[:1])
        report = json.loads((self.work / "split" / "stage.json").read_text())["report"]
        stage.write_stage(self.work, "split", m, {}, report)
        errors = split.check(m, self.work)
        self.assertTrue(any("test data must never reach train" in e for e in errors), errors)
        self.assertTrue(any("also occurs in train" in e for e in errors), errors)
        code, _, err = self.cli("check-split")
        self.assertEqual(code, 1)
        self.assertIn("test data must never reach train", err)

    def test_check_catches_split_groups(self):
        m = self.manifest()
        self.run_all(m)
        train = read(self.work / "split" / "train.jsonl.gz")
        validation = read(self.work / "split" / "validation.jsonl.gz")
        moved = dict(validation[0], group=train[0]["group"])
        records.write_jsonl_gz(self.work / "split" / "validation.jsonl.gz", [moved] + validation[1:])
        stage.write_stage(self.work, "split", m, {}, json.loads((self.work / "split" / "stage.json").read_text())["report"])
        self.assertTrue(any("in both train and validation" in e for e in split.check(m, self.work)))

    def test_check_catches_private_sources_in_public_line(self):
        m = self.manifest()
        self.run_all(m, "private")
        self.assertEqual(split.check(m, self.work), [])
        m2 = self.manifest(lambda s: s["benign-lab"].update(public_model=False))
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        doc["report"]["line"] = "public"
        stage.write_stage(self.work, "split", m2, {}, doc["report"])
        self.assertTrue(any("may not train or select the public model" in e for e in split.check(m2, self.work)))

    def test_output_is_deterministic(self):
        m = self.manifest()
        self.run_all(m)
        first = {p.name: p.read_bytes() for p in (self.work / "split").glob("*.gz")}
        self.assertEqual(len(first), 6)  # three records files, three token tables
        self.run_all(m)
        self.assertEqual(first, {p.name: p.read_bytes() for p in (self.work / "split").glob("*.gz")})


class AttackLabBase(Base):
    """The fixture sources plus the real manifest's attack-lab sources, ingested."""

    RUN = "20261211T115127Z"

    def setUp(self):
        super().setUp()
        import yaml

        with open(fixtures.REAL_MANIFEST, encoding="utf-8") as f:
            real = {s["name"]: s for s in yaml.safe_load(f)["sources"]}
        with open(self.manifest_path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        doc["sources"] += [real["attack-lab"], real["attack-lab-test"], real["attack-lab-benign"]]
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f, sort_keys=False)
        self.m = Manifest(self.manifest_path)
        ingest.run(self.m, self.raw, self.work, ["benign-lab", "benign-lab-test", "payloadsallthethings"])

    def request(self, source, tool, ident, label, target, path):
        return records.request_record(
            id=f"{source}/{self.RUN}/{tool}/{ident}", source=source, licence="own", label=label,
            group=f"{self.RUN}/{target}", method=b"GET", target=path.encode(),
            headers=[(b"Host", f"{target}.lab.test".encode())], body=b"", body_state="none")

    def add_ingest(self, by_source):
        doc = json.loads((self.work / "ingest" / "stage.json").read_text())
        for name, recs in by_source.items():
            records.write_jsonl_gz(self.work / "ingest" / f"{name}.jsonl.gz", recs)
            doc["report"]["sources"][name] = {"records": len(recs)}
        stage.write_stage(self.work, "ingest", self.m, doc["inputs"], doc["report"])


class LaterLabRun(AttackLabBase):
    """A lab run that only the training sources list adds training records and leaves the test file unchanged."""

    LATER = "20261218T073226Z"

    def later(self, ident, path):
        rec = self.request("attack-lab", "nikto", ident, "other_attack", "dvwa", path)
        return dict(rec, id=rec["id"].replace(self.RUN, self.LATER), group=rec["group"].replace(self.RUN, self.LATER))

    def split_with(self, lab):
        test = [self.request("attack-lab-test", "nikto", i, "other_attack", "mutillidae", p)
                for i, p in (("t0", "/x?f=../../etc/passwd"), ("t1", "/y?f=../../etc/shadow"), ("t2", "/z?f=../../etc/group"))]
        self.add_ingest({"attack-lab": lab, "attack-lab-test": test, "attack-lab-benign": []})
        extract.run(self.m, self.work)
        rep = split.run(self.m, self.work)
        # Both sides: with two groups, one goes to validation.
        ids = {r["id"] for side in ("train", "validation") for r in read(self.work / "split" / f"{side}.jsonl.gz")
               if r["source"] == "attack-lab"}
        return rep, (self.work / "split" / "test.jsonl.gz").read_bytes(), ids

    def test_a_later_run_gives_way_to_test(self):
        # t0's key is already a training key of the first run, so test lost it before the later run came.
        first = [self.request("attack-lab", "nikto", "a0", "other_attack", "dvwa", "/x?f=../../etc/passwd")]
        rep, before, _ = self.split_with(first)
        self.assertEqual(rep["left_out_for_test"], {})
        rep, after, ids = self.split_with(first + [self.later("n1", "/y?f=../../etc/shadow"),
                                                   self.later("n2", "/new?f=../../etc/hosts")])
        self.assertEqual(before, after)
        self.assertEqual(rep["left_out_for_test"], {"attack-lab": {"nikto": 1}})
        self.assertEqual(ids, {f"attack-lab/{self.RUN}/nikto/a0", f"attack-lab/{self.LATER}/nikto/n2"})
        test = {r["id"].rsplit("/", 1)[1] for r in read(self.work / "split" / "test.jsonl.gz")
                if r["source"] == "attack-lab-test"}
        self.assertEqual(test, {"t1", "t2"})

    def test_a_run_the_test_sources_list_still_wins_over_test(self):
        # The old direction is unchanged: a key of the shared run leaves test, not train.
        rep, _, ids = self.split_with([self.request("attack-lab", "nikto", "a1", "other_attack", "dvwa", "/y?f=../../etc/shadow")])
        self.assertEqual(rep["left_out_for_test"], {})
        self.assertEqual(ids, {f"attack-lab/{self.RUN}/nikto/a1"})
        self.assertEqual(rep["splits"]["test"]["sources"]["attack-lab-test"], {"other_attack": 2})


class AttackLabSplit(AttackLabBase):
    """Issue #110: the per-(tool, class) cap and unflagged attack requests, on attack-lab records.

    These tests use one bucket per (tool, class) (group_buckets=1), so the tool's records
    form one group that stays in train with validation_percent 0.
    """

    def setUp(self):
        super().setUp()
        # The sqli group of the payload list moves to validation only if its
        # hash is the lower one: pick a training tool whose split group (one
        # bucket) hashes higher, so the attack-lab records stay in train with
        # validation_percent 0.
        pat = next(r["group"] for r in read(self.work / "ingest" / "payloadsallthethings.jsonl.gz")
                   if r["label"] == "sqli")
        self.tool = tool = next(t for t in sorted(adapters.TRAIN_TOOLS - {"baseline"})
                                if split._hash(f"attack-lab/{t}/sqli/b00") > split._hash(pat))
        target = "dvwa"
        # Distinct after deduplication, which folds digit runs: words, not numbers.
        lab = [self.request("attack-lab", tool, f"g{i}", "sqli", target, f"/vulnerable?id=1%27+OR+%27{w}%27%3D%27{w}")
               for i, w in enumerate(("alpha", "bravo", "charlie", "delta", "echo"))]
        # A crawl inside the tool's window: no field the prefilter flags.
        lab.append(self.request("attack-lab", tool, "crawl", "sqli", target, "/about"))
        test = [self.request("attack-lab-test", "sqlmap", "s0", "sqli", "mutillidae", "/index.php?page=1%27+AND+SLEEP(5)--+"),
                self.request("attack-lab-test", "sqlmap", "s1", "sqli", "mutillidae", "/home")]
        # The baseline sends the crawl's request too: a benign copy of an unflagged record.
        benign = [self.request("attack-lab-benign", "baseline", "b0", "benign", target, "/about")]
        self.add_ingest({"attack-lab": lab, "attack-lab-test": test, "attack-lab-benign": benign})
        extract.run(self.m, self.work)
        # Prefilter version 1 flags every path (it holds `/`), so no real
        # request is unflagged today; clear the crawl's fields by hand.
        for name, ident in (("attack-lab", f"{tool}/crawl"), ("attack-lab-test", "sqlmap/s1")):
            path = self.work / "extract" / f"{name}.jsonl.gz"
            recs = read(path)
            for r in recs:
                if r["id"].endswith(ident):
                    r["fields"] = [dict(f, windows=[0, 0]) for f in r["fields"]]
                    r["windows"] = 0
            records.write_jsonl_gz(path, recs)
        doc = json.loads((self.work / "extract" / "stage.json").read_text())
        stage.write_stage(self.work, "extract", self.m, doc["inputs"], doc["report"])

    def test_tool_of_reads_the_attack_lab_id(self):
        self.assertEqual(split.tool_of({"source": "attack-lab", "id": f"attack-lab/{self.RUN}/commix/01J"}), "commix")
        self.assertIsNone(split.tool_of({"source": "payloadsallthethings", "id": "payloadsallthethings/a.txt:1"}))
        with self.assertRaisesRegex(stage.StageError, "<source>/<run>/<tool>/<event>"):
            split.tool_of({"source": "attack-lab", "id": "attack-lab/no-tool"})

    def test_cap_and_unflagged_requests(self):
        rep = split.run(self.m, self.work, "public", 0, tool_class_cap=2, group_buckets=1)
        cap = rep["tool_class_cap"]
        self.assertEqual(cap["cap"], 2)
        self.assertEqual(cap["pairs"], {f"{self.tool}/sqli": {"records": 5, "kept": 2, "dropped": 3}})
        self.assertIn("not capped", cap["uncapped"])
        train = read(self.work / "split" / "train.jsonl.gz")
        lab = [r for r in train if r["source"] == "attack-lab"]
        self.assertEqual(len(lab), 2)
        self.assertEqual(rep["splits"]["train"]["dropped_by_cap"], 3)
        # The kept records are the ones with the lowest SHA-256 of their id.
        ids = sorted((f"attack-lab/{self.RUN}/{self.tool}/g{i}" for i in range(5)),
                     key=lambda i: hashlib.sha256(i.encode()).hexdigest())
        self.assertEqual(sorted(r["id"] for r in lab), sorted(ids[:2]))
        # The crawl is neither benign nor attack: not in train, counted per source and tool.
        self.assertNotIn(f"attack-lab/{self.RUN}/{self.tool}/crawl", {r["id"] for r in train})
        self.assertEqual(rep["splits"]["train"]["unflagged_attack_requests"], {"attack-lab": {self.tool: 1}})
        # Other sources are never capped.
        self.assertEqual(rep["splits"]["train"]["sources"]["payloadsallthethings"],
                         split.run(self.m, self.work, "public", 0, tool_class_cap=1, group_buckets=1)["splits"]["train"]["sources"]
                         ["payloadsallthethings"])
        # Test keeps its unflagged request; evaluate counts it on its own and scores the other.
        split.run(self.m, self.work, "public", 0, tool_class_cap=2, group_buckets=1)
        test = read(self.work / "split" / "test.jsonl.gz")
        self.assertEqual({r["id"] for r in test if r["source"] == "attack-lab-test"},
                         {f"attack-lab-test/{self.RUN}/sqlmap/s0", f"attack-lab-test/{self.RUN}/sqlmap/s1"})
        # split writes the windows again with shrike_core (which flags the
        # path): clear s1 by hand once more in a copy for evaluate.
        for r in test:
            if r["id"].endswith("sqlmap/s1"):
                r["fields"] = [dict(f, windows=[0, 0]) for f in r["fields"]]
                r["windows"] = 0
        copy = self.tmp / "test-unflagged.jsonl.gz"
        records.write_jsonl_gz(copy, test)
        side = {}
        attacks, _cleared, _fields = evaluate._attack_sets(replay.Raw(self.work), copy, "attack-test", side)
        self.assertEqual(side["unflagged_requests"],
                         {"requests": 1, "per_source": {"attack-lab-test": 1}, "per_tool": {"sqlmap": 1}})
        self.assertEqual(attacks.label, ["sqli"])
        self.assertEqual(attacks.group, ["recorded"])
        self.assertEqual(attacks.tool, ["sqlmap"])
        self.assertEqual(side["set_aside_requests"], {r: {"requests": 0, "per_class": {}} for r in labels.SET_ASIDE})
        self.assertEqual(side["recon_requests"], {"requests": 0, "per_tool": {}})
        self.assertEqual(side["upload_requests"], {"requests": 0, "per_class": {}})
        self.assertEqual(side["relabelled_requests"], {})
        # Issue #153: the same request labelled xss, with nothing an XSS payload needs in any field, is payload-free:
        # counted and set apart, not scored with the attacks. One `<` anywhere makes it an attack again. The fixture's
        # tool is sqlmap, an injection tool whose requests are never set aside (labels.PAYLOAD_TOOLS): the
        # set-aside checks run with that list empty, and the rule itself is checked after them.
        no_payload_tools = unittest.mock.patch.object(labels, "PAYLOAD_TOOLS", frozenset())
        no_payload_tools.start()
        self.addCleanup(no_payload_tools.stop)
        for r in test:
            if r["id"].endswith("sqlmap/s0"):
                r["label"] = "xss"
                r["fields"] = [records.put_bytes({k: v for k, v in f.items() if not k.startswith("decoded")},
                                                 "decoded", b"Lookup DNS") for f in r["fields"]]
        records.write_jsonl_gz(copy, test)
        side, aside = {}, {r: evaluate.Set(r) for r in labels.SET_ASIDE}
        attacks, _cleared, _fields = evaluate._attack_sets(replay.Raw(self.work), copy, "attack-test", side, aside)
        self.assertEqual(attacks.requests, [])
        self.assertEqual(side["set_aside_requests"]["payload_free"],
                         {"requests": 1, "per_class": {"xss": {"requests": 1, "per_tool": {"sqlmap": 1}}}})
        self.assertEqual(side["set_aside_requests"]["uninspected"]["requests"], 0)
        self.assertEqual((aside["payload_free"].label, aside["payload_free"].tool), (["xss"], ["sqlmap"]))
        # Set aside on both bases: the current basis keeps its reason, for evaluate's both-bases table.
        self.assertEqual(aside["payload_free"].current, [("xss", "payload_free")])
        for r in test:
            if r["id"].endswith("sqlmap/s0"):
                records.put_bytes(r["fields"][-1], "decoded", b"Lookup <DNS")
        records.write_jsonl_gz(copy, test)
        side = {}
        attacks, _cleared, _fields = evaluate._attack_sets(replay.Raw(self.work), copy, "attack-test", side)
        self.assertEqual((attacks.label, side["set_aside_requests"]["payload_free"]["requests"]), (["xss"], 0))
        # Issue #157: the same request labelled cmdi, with nothing a payload needs, is set aside under cmdi on the
        # per-template basis; on the current basis it is still an attack.
        for r in test:
            if r["id"].endswith("sqlmap/s0"):
                r["label"] = "cmdi"
                records.put_bytes(r["fields"][-1], "decoded", b"Lookup DNS")
        records.write_jsonl_gz(copy, test)
        side, aside = {}, {r: evaluate.Set(r) for r in labels.SET_ASIDE}
        attacks, _cleared, _fields = evaluate._attack_sets(replay.Raw(self.work), copy, "attack-test", side, aside)
        self.assertEqual(attacks.requests, [])
        self.assertEqual(side["set_aside_requests"]["payload_free"]["per_class"],
                         {"cmdi": {"requests": 1, "per_tool": {"sqlmap": 1}}})
        self.assertEqual(aside["payload_free"].current, [("cmdi", None)])
        # The same payload-free request from sqlmap is never set aside: an attack on both bases.
        no_payload_tools.stop()
        side, aside = {}, {r: evaluate.Set(r) for r in labels.SET_ASIDE}
        attacks, _cleared, _fields = evaluate._attack_sets(replay.Raw(self.work), copy, "attack-test", side, aside)
        self.assertEqual((attacks.label, attacks.tool), (["cmdi"], ["sqlmap"]))
        self.assertEqual(side["set_aside_requests"]["payload_free"]["requests"], 0)

    def test_xss_set_aside_rule(self):
        def rec(*fields, label="xss", payload_fields=None):
            return {"label": label, "payload_fields": payload_fields,
                    "fields": [records.put_bytes({"kind": k}, "decoded", v) for k, v in fields]}
        crawl = [("path", b"/index.php"), ("query", b"Lookup DNS"), ("query", b"v3dm0s"), ("form", b"45R3YEXENU97S"),
                 ("form_name", b"hosted_button_id"), ("path", b"/https://www.paypal.com/cgi-bin/webscr"),
                 ("header", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                 ("header", b"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"),
                 ("header", b"https://shop.example.com/index.php")]
        # XSStrike's crawl, reflection markers, random ids and browser headers: payload-free.
        self.assertEqual(evaluate.xss_set_aside(rec(*crawl)), "payload_free")
        payloads = (
            b"<svg/onload=alert(1)>", b'" autofocus onfocus=alert(1) x="', b"javascript:alert(1)", b"%3Cscript%3E",
            b"&#60;script&#62;", b"'-alert(1)-'", b"`${alert(1)}`", b"x onmouseover = alert(1)",
            b"\\u003cimg src=x\\u003e",
            # #156 review: shapes the first rule missed.
            b"alert(document.domain)//", b"1;alert(document.cookie)//", b"};alert(1)//", b"{alert(document.domain)}",
            b"(alert(1),{})", b"&quot;;alert(1)//", b"javascript&colon;alert(document.domain);dd&sol;&sol;",
            b"java\tscript:alert(1)", b"java\nscript:alert(1)", b"{{constructor.constructor(name)()}}",
            b"${alert(1)}", b"#{alert(1)}", b"data:image/svg+xml;base64,PHN2Zz4=", b"data:application/xhtml+xml,x",
            b"expression(alert(1))", b"-moz-binding:url(x)", b"[script]alert(document.domain)[/script]",
            b"%253Cscript%253E", b"\\74script", b"\\u{3c}", b"%u003cscript", b"+ADw-script+AD4-",
            b"srcdoc=&lt;script&gt;", b"\\x3cscript", b"\xef\xbc\x9cscript\xef\xbc\x9e",
            b"/test.txt\r\nSet-Cookie: x=1", b"uIqkAOOc(1)", b"https://interact.sh", b"/\\/\\interact.sh/",
            b"../../../../etc/passwd", b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", b"JzthbGVydChkb2N1bWVudC5kb21haW4pOy8v",
            b"PC9zY3JpcHQ PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg", b"(alert)(1)", b"alert?.(1)", b"x;(confirm) (1)",
            # A raw-deflated, base64-encoded payload (as SAMLRequest in the redirect binding).
            base64.b64encode(zlib.compress(b"<svg onload=alert(1)>")[2:-4]))
        for p in payloads:
            self.assertIsNone(evaluate.xss_set_aside(rec(*crawl, ("query", p))), p)
        # A payload in a header still counts; a URL there (a Referer) does not.
        self.assertIsNone(evaluate.xss_set_aside(rec(("path", b"/"), ("header", b"<script>alert(1)</script>"))))
        # A file upload or an .svg: the payload may be in a part the MVP does not inspect.
        self.assertEqual(evaluate.xss_set_aside(rec(("path", b"/upload.php"), ("multipart_name", b"file"),
                                                    ("multipart_filename", b"x.svg"))), "uninspected")
        self.assertEqual(evaluate.xss_set_aside(rec(("path", b"/unsafe/plain/raw.example.org/xss.svg"))),
                         "uninspected")
        # A SAML message whose base64 is not text, even after a raw inflate, is not inspected; one that inflates to
        # XML holds a payload; random bytes under another name are an id.
        opaque = base64.b64encode(bytes(range(256)) * 2)
        self.assertEqual(evaluate.xss_set_aside(rec(*crawl, ("form_name", b"SAMLResponse"), ("form", opaque))),
                         "uninspected")
        self.assertEqual(evaluate.xss_set_aside(rec(*crawl, ("query_name", b"token"), ("query", opaque))),
                         "payload_free")
        saml = base64.b64encode(zlib.compress(b"<samlp:AuthnRequest ID=\"x\"/>")[2:-4])
        self.assertIsNone(evaluate.xss_set_aside(rec(*crawl, ("query_name", b"SAMLRequest"), ("query", saml))))
        # Only recorded xss requests: other classes, and placed payloads (payload_fields known), never.
        self.assertIsNone(evaluate.xss_set_aside(rec(*crawl, label="sqli")))
        self.assertIsNone(evaluate.xss_set_aside(rec(*crawl, payload_fields=[0])))

    def test_unflagged_record_claims_no_key(self):
        # The unflagged crawl (attack-lab) is read before the baseline's
        # identical benign request (attack-lab-benign); the benign copy is
        # still written, with no label conflict. (Validation percent 1 so the
        # validation cap, 200 x 1 // 99 = 2, keeps the baseline record
        # wherever the benign class puts its group.)
        rep = split.run(self.m, self.work, "public", 1, tool_class_cap=200, group_buckets=1)
        self.assertEqual(split.check(self.m, self.work), [])
        written = {r["id"]: r for s in ("train", "validation") for r in read(self.work / "split" / f"{s}.jsonl.gz")}
        b0 = f"attack-lab-benign/{self.RUN}/baseline/b0"
        self.assertIn(b0, written)
        crawl = next(r for r in read(self.work / "extract" / "attack-lab.jsonl.gz") if r["windows"] == 0)
        self.assertEqual(written[b0]["dedup_key"], crawl["dedup_key"])
        self.assertNotIn(crawl["id"], written)
        for s in ("train", "validation"):
            self.assertEqual(rep["splits"][s]["label_conflicts"], 0, s)
        self.assertEqual(rep["splits"]["train"]["unflagged_attack_requests"], {"attack-lab": {self.tool: 1}})
        # The benign baseline keeps its own group.
        self.assertEqual(split.split_group(written[b0]), f"{self.RUN}/dvwa")

    def test_check_catches_cap_and_unflagged_violations(self):
        split.run(self.m, self.work, "public", 0, tool_class_cap=2, group_buckets=1)
        self.assertEqual(split.check(self.m, self.work), [])
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        doc["report"]["tool_class_cap"]["cap"] = 1
        stage.write_stage(self.work, "split", self.m, doc["inputs"], doc["report"])
        errors = split.check(self.m, self.work)
        self.assertTrue(any(f"tool {self.tool}, class sqli; the cap is 1" in e for e in errors), errors)
        crawl = next(r for r in read(self.work / "extract" / "attack-lab.jsonl.gz") if r["windows"] == 0)
        train = read(self.work / "split" / "train.jsonl.gz")
        records.write_jsonl_gz(self.work / "split" / "train.jsonl.gz", train + [crawl])
        doc["report"]["tool_class_cap"]["cap"] = 2
        stage.write_stage(self.work, "split", self.m, doc["inputs"], doc["report"])
        errors = split.check(self.m, self.work)
        self.assertTrue(any("no prefilter-flagged field" in e for e in errors), errors)


class AttackLabRecon(AttackLabBase):
    """Issue #157: a scanner's payload-free request is recon, never trained or validated on; one with a payload is."""

    def setUp(self):
        super().setUp()
        # The lab's browser User-Agent is what the prefilter flags in a nikto probe (adapters.LAB_USER_AGENTS).
        ua = (b"User-Agent", adapters.LAB_USER_AGENTS[4])
        lab = [records.request_record(
            id=f"attack-lab/{self.RUN}/nikto/{ident}", source="attack-lab", licence="own", label="other_attack",
            group=f"{self.RUN}/dvwa", method=b"GET", target=path, headers=[(b"Host", b"dvwa.lab.test"), ua], body=b"",
            body_state="none") for ident, path in (("probe", b"/u9M4HxhN.bak"), ("pipe", b"/u9M4HxhN.pl%7Cdir"))]
        self.add_ingest({"attack-lab": lab, "attack-lab-test": [], "attack-lab-benign": []})
        extract.run(self.m, self.work)

    def test_recon_is_left_out_of_train(self):
        rep = split.run(self.m, self.work, "public", 0, group_buckets=1)
        self.assertEqual(split.check(self.m, self.work), [])
        train = {r["id"] for r in read(self.work / "split" / "train.jsonl.gz")}
        self.assertIn(f"attack-lab/{self.RUN}/nikto/pipe", train)
        self.assertNotIn(f"attack-lab/{self.RUN}/nikto/probe", train)
        self.assertEqual(rep["splits"]["train"]["recon_requests"], {"attack-lab": {"nikto": 1}})
        self.assertEqual(rep["splits"]["train"]["unflagged_attack_requests"], {})
        # check() refuses a recon request in train.
        probe = next(r for r in read(self.work / "extract" / "attack-lab.jsonl.gz") if r["id"].endswith("/probe"))
        path = self.work / "split" / "train.jsonl.gz"
        records.write_jsonl_gz(path, read(path) + [probe])
        self.assertTrue(any("(recon) is never trained" in e for e in split.check_files(self.m, self.work / "split",
                                                                                     "public")))


class LabelRules(unittest.TestCase):
    """Issue #157: the set-aside rule for every class, recon, and the per-template nuclei label."""

    @staticmethod
    def rec(*fields, label="cmdi", payload_fields=None):
        """A record of (kind, value) fields, or (kind, value, name) for a header."""
        return {"label": label, "payload_fields": payload_fields,
                "fields": [records.put_bytes({"kind": f[0], "name": f[2] if len(f) > 2 else ""}, "decoded", f[1])
                           for f in fields]}

    def test_set_aside_every_class(self):
        step = [("path", b"/wp-content/plugins/x/readme.txt"), ("query", b"76201"), ("form", b"wplf_submit"),
                ("header", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept"),
                ("header", b"http://mutillidae.lab.test/index.php?page=home.php", "Referer"),
                ("query_name", b"_fields"), ("query", b"id"), ("query_name", b"page"), ("query", b"home.php"),
                ("header", b"Basic YWRtaW46YWRtaW4=", "Authorization"), ("header", b"8.8.8.0", "X-Forwarded-For")]
        for cls in ("sqli", "cmdi", "traversal", "ssti", "xxe", "other_attack"):
            self.assertEqual(labels.set_aside(self.rec(*step, label=cls)), "payload_free", cls)
        payloads = {
            "sqli": (b"1 AND 5432=5432", b"1 or sleep(5)", b"1 ORDER BY 3", b"x' OR '1'='1"),
            "cmdi": (b"example.org|id", b"$(whoami)", b"-c 'echo x | rev'", b"cat /etc/passwd"),
            "traversal": (b"../../etc/passwd", b"c:/Windows/system.ini", b"WEB-INF/web.xml", b"/proc/self/environ"),
            "ssti": (b"{{7*7}}", b"${7*7}", b"#{7*7}", b"*{7*7}", b"<%= 7*7 %>"),
            "xxe": (b'<!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]>',),
            "other_attack": (b"http://oast.me", b"//oast.me", b"www.google.com/", b"oast.fun?", b"localhost:22",
                             b"[$ne]", b"*)(uid=*"),
        }
        for cls, ps in payloads.items():
            for p in ps:
                self.assertIsNone(labels.set_aside(self.rec(*step, ("query", p), label=cls)), (cls, p))
        # Open-redirect probes in the path; an outside host is a payload outside the path only.
        for p in (b"//oast.me", b"/https:oast.me", b"/\\oast.me", b"///\\@oast.me", b"/index.php/interact.sh"):
            self.assertIsNone(labels.set_aside(self.rec(("path", p), label="other_attack")), p)
        self.assertEqual(labels.set_aside(self.rec(("path", b"/u9M4HxhN.com"), label="other_attack")), "payload_free")
        # An upload with no payload in an inspected field: uninspected. A server-side script's name is a payload.
        self.assertEqual(labels.set_aside(self.rec(("path", b"/upload.php"), ("multipart_filename", b"x.png"))),
                         "uninspected")
        self.assertIsNone(labels.set_aside(self.rec(("path", b"/upload.php"), ("multipart_filename", b"x.php"))))
        # xss keeps issue #153's rule; benign and placed payloads are never set aside.
        crawl = self.rec(("path", b"/https://www.paypal.com/cgi-bin/webscr"), label="xss")
        self.assertEqual(labels.set_aside(crawl), labels.xss_set_aside(crawl))
        self.assertIsNone(labels.set_aside(self.rec(*step, label="benign")))
        self.assertIsNone(labels.set_aside(self.rec(*step, payload_fields=[0])))

    def test_script_upload(self):
        # Decision 0018: a request whose only payload is a script's file name, in an upload or a file parameter.
        R = self.rec
        up = R(("path", b"/upload.php"), ("multipart_filename", b"shell.php"))
        field = R(("path", b"/index.php"), ("form_name", b"filename"), ("form", b"x.jsp"), label="other_attack")
        for rec in (up, field):
            self.assertTrue(labels.script_upload(rec, "nuclei"))
            self.assertIsNone(labels.set_aside(rec))  # still a payload under decision 0016, so not set aside
            self.assertEqual(labels.evaluation_label(rec, "nuclei"), (rec["label"], None))  # training paths unchanged
        # Never for an injection tool, a placed payload-list value, a benign record or a non-script upload.
        for tool in labels.PAYLOAD_TOOLS:
            self.assertFalse(labels.script_upload(up, tool), tool)
        self.assertFalse(labels.script_upload(dict(up, payload_fields=[0]), "nuclei"))
        self.assertFalse(labels.script_upload(dict(up, label="benign"), "nuclei"))
        self.assertFalse(labels.script_upload(R(("path", b"/upload.php"), ("multipart_filename", b"x.png")), "nuclei"))
        # Another payload beside the script name keeps the request in its class.
        self.assertFalse(labels.script_upload(R(("path", b"/upload.php"), ("multipart_filename", b"x.php"),
                                                ("query", b"$(whoami)")), "nuclei"))
        self.assertFalse(labels.script_upload(R(("path", b"/upload.php"), ("multipart_filename", b"../x.php")),
                                              "nuclei"))
        # A file parameter whose value is a URL or a traversal: the payload is the URL or the traversal, not a
        # script's name, so the request stays in its gated class (the 13 requests of the #230 recount, PR #231).
        for value, cls in ((b"http://interact.sh", "other_attack"), (b"//interact.sh/x.php", "other_attack"),
                           (b"../../../../wp-config.php", "traversal")):
            for name in (b"dest", b"filename"):
                rec = R(("path", b"/index.php"), ("query_name", name), ("query", value), label=cls)
                self.assertIsNone(labels.set_aside(rec), (name, value))
                self.assertFalse(labels.script_upload(rec, "nuclei-tags"), (name, value))
                self.assertEqual(labels.evaluation_label(rec, "nuclei-tags"), (cls, None), (name, value))

    def test_set_aside_review_families(self):
        # The payloads the review of issue #157 found set aside: each one now keeps its request in the attack set.
        P = lambda *fields: labels.set_aside(self.rec(("path", b"/index.php"), *fields))  # noqa: E731
        cases = [
            # sqlmap's boolean template, a numeric context closed, comment terminators, SQL in a custom header
            [("query", b"(CASE WHEN 6749=6749 THEN 6749 ELSE NULL END)")], [("query", b"-165)")],
            [("query", b"* from wp_users-- -")], [("query", b"wp_users --")],
            [("header", b"tenant1; SELECT pg_sleep(8)--", "Site")],
            # an environment variable as the parameter name; PHP callables, alone and nested
            [("query_name", b"LD_DEBUG"), ("query", b"help")], [("query", b"phpinfo")], [("form", b"var_dump")],
            [("query", b"what=-1&_controller=phpinfo")],
            # admin creation
            [("query", b"createadministrator")], [("query", b"wp_insert_user")], [("query", b"administrator")],
            [("json", b"_admin")],
            # expression and arithmetic probes
            [("query", b"J4RipS%{128*128}")], [("query", b"[@225*40323%]")], [("query", b"8601*6460")],
            [("json", b"$\\A{3*3333}")],
            # a command at the end of a value, or as the value of a command parameter
            [("query", b"nohup id")], [("form_name", b"cmd"), ("form", b"id")], [("json_name", b"entrypoint"),
                                                                                 ("json", b"id")],
            # encoded: base64 with bad padding, Basic credentials, a base64 path segment, elFinder, tilde-hex
            [("query", b"YGlkID4gdWtwaGUudHh0YA===")], [("header", b"Basic JztsczsnOmRvZXNub3RtYXR0ZXI=",
                                                         "Authorization")],
            [("path", b"/volume/stream/Rmx1aWc=/P2ZpbGU9Li4vLi4vLi4vZXRjL3Bhc3N3ZA==")],
            [("query", b"l1_Li8vLi4vLy4uLy8uLi9ldGMvcGFzc3dk")],
            [("query", b"~31~27~20union~20all~20select~20~27x~27~2d~2d")],
            # traversal in a header, a bare `..`, an upload's script name
            [("header", b"///etc/passwd#.xml", "X-Forwarded-Host")], [("query", b"..")], [("query_name", b"/..")],
            [("form_name", b"filename"), ("form", b"x.php")],
            # SSRF and redirect in headers; a Jolokia-escaped URL; an HTTP.sys range overflow
            [("header", b"interact.sh", "X-Forwarded-Host")], [("header", b"https://foo.nl", "X-Forwarded-Prefix")],
            [("path", b"/jolokia/exec/x/reloadByURL/http:!/!/random:915!/")],
            [("header", b"bytes=0-18446744073709551615", "Range")],
        ]
        for fields in cases:
            self.assertIsNone(P(*fields), fields)
        # Still payload-free: an ordinary id field, a page name, a lab Referer, Basic admin:admin, a random token.
        for fields in ([("query_name", b"_fields"), ("query", b"id")],
                       [("query_name", b"page"), ("query", b"home.php")],
                       [("header", b"http://mutillidae.lab.test/", "Referer")],
                       [("header", b"Basic YWRtaW46YWRtaW4=", "Authorization")],
                       [("query", b"3NKSb3POXtKVLLd9x5bBvDJvvJI")]):
            self.assertEqual(P(*fields), "payload_free", fields)

    def test_payload_tools_never_set_aside(self):
        step = self.rec(("path", b"/index.php"), ("query", b"user-info.php"), label="sqli")
        self.assertEqual(labels.set_aside(step), "payload_free")
        self.assertEqual(labels.evaluation_label(step, "nuclei"), ("sqli", "payload_free"))
        for tool in ("sqlmap", "ghauri", "commix"):
            self.assertEqual(labels.evaluation_label(step, tool), ("sqli", None), tool)

    def test_recon(self):
        crawl = (self.rec(("path", b"/u9M4HxhN.bak"), label="other_attack"),
                 self.rec(("path", b"/styles/gritter/jquery.gritter.css"), label="other_attack"),
                 self.rec(("path", b"/index.php"), ("query", b"register.php"), label="other_attack"),
                 self.rec(("path", b"/includes/"), ("query", b"N;O=D"), label="other_attack"),
                 self.rec(("path", b"/includes/"), ("query", b"thishouldnotexistandhopefullyitwillnot"),
                          label="other_attack"))
        for r in crawl:
            self.assertTrue(labels.recon(r, "zap"), r)
            self.assertTrue(labels.recon(r, "nikto"), r)
            self.assertFalse(labels.recon(r, "nuclei-tags"), r)
            self.assertEqual(labels.evaluation_label(r, "zap"), (labels.RECON, labels.RECON))
        for p in (b"/WEB-INF/web.xml", b"http://www.google.com/", b"c:\\Windows\\system.ini", b"x;ls"):
            r = self.rec(("path", b"/includes/"), ("query", p), label="other_attack")
            self.assertFalse(labels.recon(r, "zap"), p)
            self.assertEqual(labels.evaluation_label(r, "zap"), ("other_attack", None))
        self.assertFalse(labels.recon(self.rec(("path", b"/u9M4HxhN.pl|dir"), label="other_attack"), "nikto"))

    def test_nuclei_label(self):
        table = pathlib.Path(tempfile.mkdtemp()) / "paths.tsv"
        self.addCleanup(shutil.rmtree, table.parent)
        table.write_text("# a test table\n"
                         "phpwiki-lfi\txss,traversal\txss,traversal\t/phpwiki/index.php/{{}}\n"
                         "x-redirect\txss,other_attack\txss,other_attack\t/logout.php\n"
                         "any\tcmdi\tcmdi\t/{{}}\n"
                         "cmd\tcmdi\tcmdi\t/cgi-bin/{{}}.cgi\n", encoding="utf-8")

        def label(run, *fields):
            r = self.rec(*fields, label=run)
            return labels.nuclei_label(r, table), labels.evaluation_label(r, "nuclei-tags", table)
        # The matched step's payload names the class of a template with two.
        self.assertEqual(label("xss", ("path", b"/phpwiki/index.php/x"), ("query", b"../../etc/passwd"))[0],
                         "traversal")
        self.assertEqual(label("xss", ("path", b"/logout.php"), ("query", b"https://oast.me"))[0], "other_attack")
        self.assertEqual(label("xss", ("path", b"/logout.php"), ("query", b"<script>"))[0], "xss")
        # A payload-free step keeps the run's class, and is set aside.
        self.assertEqual(label("xss", ("path", b"/phpwiki/index.php/passwd")),
                         ("xss", ("xss", "payload_free")))
        # A template of another run is not a candidate; a pattern that is only a variable says nothing.
        self.assertEqual(label("sqli", ("path", b"/logout.php"), ("query", b"https://oast.me"))[0], "sqli")
        self.assertEqual(label("xss", ("path", b"/anything"), ("query", b"$(id)"))[0], "xss")
        self.assertEqual(label("cmdi", ("path", b"/cgi-bin/login.cgi"), ("query", b"80|id"))[0], "cmdi")
        # No candidate: the run's class.
        self.assertEqual(label("traversal", ("path", b"/other"), ("query", b"../x"))[0], "traversal")

    def test_template_table_matches_the_driver(self):
        drive = (HERE.parents[1] / "labs" / "attack" / "driver" / "drive.py").read_text(encoding="utf-8")
        m = re.search(r"^NUCLEI_TAGS = (\{.*?\})$", drive, re.M | re.S)
        self.assertEqual(ast.literal_eval(m.group(1)), labels.NUCLEI_TAGS)
        rows = [line.split("\t") for line in labels.TEMPLATE_PATHS.read_text(encoding="utf-8").splitlines()
                if line and not line.startswith("#")]
        self.assertGreater(len(rows), 1000)
        for row in rows:
            self.assertGreaterEqual(len(row), 4, row)
            self.assertTrue(set(row[1].split(",")) <= set(labels.NUCLEI_TAGS), row)
            self.assertTrue(set(filter(None, row[2].split(","))) <= set(labels.NUCLEI_TAGS), row)
            self.assertFalse(any("?" in p for p in row[3:]), row)


class EvasionReport(unittest.TestCase):
    """The evasion gate's value is never shown alone (issue #218)."""

    def test_rates_per_transform_and_the_caveat_stand_beside_the_gate(self):
        self.assertEqual(set(evaluate.EVASION_WORKS_IF), {t.name for t in transforms.EVASION})
        e = {"requests": 400, "detection_at_block": 0.65, "per_group": {
            "fullwidth": {"samples": 100, "rate": 0.0}, "html_entities": {"samples": 200, "rate": 1.0},
            "overlong_utf8": {"samples": 100, "rate": 0.6}}}
        self.assertEqual(evaluate._without(e, "fullwidth")[0], 300)
        self.assertAlmostEqual(evaluate._without(e, "fullwidth")[1], 260 / 300)
        text = "\n".join(evaluate._evasion_lines(e))
        self.assertIn("not a verified working attack", text)
        self.assertIn(f"| all (the gate) | 400 | {evaluate._fmt(0.65)} |", text)
        self.assertIn(f"| all without `fullwidth` | 300 | {evaluate._fmt(260 / 300)} |", text)
        self.assertIn(f"| `overlong_utf8` | 100 | {evaluate._fmt(0.6)} |", text)
        # Decision 0021: the caveat says the engine folds fullwidth, so a hit there is the plain payload's.
        self.assertIn("decision 0021", evaluate.EVASION_WORKS_IF["fullwidth"])
        self.assertIn("decision 0021", "\n".join(evaluate._evasion_lines(e)))
        self.assertEqual(evaluate._evasion_lines({"requests": 0, "per_group": {}}), [])
        only = {"requests": 1, "detection_at_block": 0.0, "per_group": {"fullwidth": {"samples": 1, "rate": 0.0}}}
        self.assertEqual(evaluate._without(only, "fullwidth"), (0, None))
        self.assertTrue(evaluate._evasion_lines(only))


class AttackField(AttackLabBase):
    """Issue #218: the field of a recorded attack request that holds the attack, found from the tool's start request."""

    QUERY = "/index.php?page={page}&username={user}&password=x&user-info-php-submit-button=View+Account+Details"
    SQL = "1%27%20AND%20SLEEP(5)--%20"

    def q(self, page="user-info.php", user="bob"):
        return self.QUERY.format(page=page, user=user)

    @staticmethod
    def rec(*fields, label="sqli"):
        return LabelRules.rec(("path", b"/index.php"), *fields, label=label)

    def test_start_requests_are_the_drivers(self):
        tree = ast.parse((HERE.parent.parent / "labs" / "attack" / "driver" / "drive.py").read_text(encoding="utf-8"))
        mut = next(n.value for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id == "MUT")
        urls = {k.value: v.args[1].value for k, v in zip(mut.keys, mut.values)}
        params = {k: {n.encode(): v.encode() for n, v in urllib.parse.parse_qsl(u.split("?", 1)[1])}
                  for k, u in urls.items()}
        self.assertEqual({u.split("?", 1)[0].encode() for u in urls.values()}, {attackfield.START_PATH})
        calls = {}
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.args
                    and isinstance(n.args[0], ast.Constant) and n.args[0].value == "mutillidae" and len(n.args) > 1
                    and isinstance(n.args[1], ast.Subscript)):
                continue
            start = dict(params[n.args[1].slice.value])
            for kw in n.keywords:
                if kw.arg == "data":
                    start.update({a.encode(): b.encode() for a, b in urllib.parse.parse_qsl(kw.value.value)})
            calls[n.func.attr] = (start,)
        self.assertEqual(calls, {t: s for t, s in attackfield.START.items() if t != "nuclei"})
        self.assertEqual(list(attackfield.START["nuclei"]), [params["sqli"], params["xss"], params["fi"]])

    def test_find(self):
        base = [("query", b"user-info.php", "page"), ("query", b"x", "password")]
        bob, sql = ("query", b"bob", "username"), b"bob' AND SLEEP(5)-- "
        cookies = [("cookie", b"a252117b505d10aea51200fb5651a276", "PHPSESSID"), ("cookie", b"1", "showhints")]
        find, hold = attackfield.find, attackfield.attack_field
        changed = self.rec(*base, ("query", sql, "username"), *cookies)
        self.assertEqual(find(changed, "sqlmap"), (3, None))
        self.assertEqual(hold(changed, "sqlmap"), (3, None))
        # The application's redirect to its login page is not a change by the tool.
        login = self.rec(("query", b"login.php", "page"), ("query", b"user-info.php", "redirectPage"),
                         ("query", sql, "username"))
        self.assertEqual(find(login, "sqlmap"), (3, None))
        # A cookie of the application that the tool changed is.
        self.assertEqual(find(self.rec(*base, bob, ("cookie", b"1' AND SLEEP(5)", "showhints")), "sqlmap"), (4, None))
        # A header, when every parameter is as in the start request; the lab's own Referer is not one.
        ref = ("header", b"http://mutillidae.lab.test/index.php?page=home.php'", "Referer")
        self.assertEqual(find(self.rec(*base, bob, ref, ("header", sql, "User-Agent")), "sqlmap"), (5, None))
        self.assertEqual(find(self.rec(*base, bob, ref), "sqlmap"), (None, "nothing differs"))
        self.assertEqual(find(self.rec(*base, ("query", sql, "username"), ("query", sql, "q")), "sqlmap"),
                         (None, "several differ"))
        # A neutral value is named by find and is no attack field.
        neutral = self.rec(*base, ("query", b"v3dm0s", "username"))
        self.assertEqual(find(neutral, "sqlmap"), (3, None))
        self.assertEqual(hold(neutral, "sqlmap"), (None, "neutral value"))
        self.assertEqual(find(changed, "nikto"), (None, "no start request"))
        crawl = LabelRules.rec(("path", b"/robots.txt"), ("query", sql, "username"), label="sqli")
        self.assertEqual(find(crawl, "sqlmap"), (None, "another path"))
        for r, tool in ((changed, "sqlmap"), (changed, "nikto"), (crawl, "sqlmap"), (login, "ghauri")):
            why = find(r, tool)[1]
            self.assertTrue(why is None or why in attackfield.NO_FIELD, why)

    def test_evasion_and_prefilter_count_on_recorded_requests(self):
        S = "attack-lab-test"
        test = [self.request(S, "sqlmap", "user", "sqli", "mutillidae", self.q(user="bob" + self.SQL)),
                self.request(S, "sqlmap", "like", "sqli", "mutillidae",
                             self.q(user="bob%27%20AND%20x%20LIKE%20%27%25a%2Bb%25")),
                self.request(S, "sqlmap", "start", "sqli", "mutillidae", self.q()),
                self.request(S, "nikto", "probe", "other_attack", "mutillidae", "/index.php?page=../../etc/passwd")]
        self.add_ingest({"attack-lab": [], S: test, "attack-lab-benign": []})
        extract.run(self.m, self.work)
        split.run(self.m, self.work, "public", 0)
        before = (self.work / "split" / "test.jsonl.gz").read_bytes()
        rep = augment.run(self.m, self.work)["test_evasion"]
        self.assertEqual((self.work / "split" / "test.jsonl.gz").read_bytes(), before)
        self.assertEqual(rep["recorded_fields"], {"nikto": {"no start request": 1},
                                                  "sqlmap": {"found": 2, "nothing differs": 1}})
        self.assertEqual(rep["recorded_values"], {"sqlmap/sqli": {"distinct": 2, "used": 2}})
        path = self.work / "augment" / "test-evasion.jsonl.gz"
        recs = read(path)
        self.assertEqual(len(recs), 8)  # two values, four transforms
        raw = replay.Raw(self.work)
        by_name = {t.name: t for t in transforms.EVASION}
        for r in recs:
            a = r["augment"]
            self.assertEqual(a["placement"], "query")
            # The model sees the transformed value exactly, `%` and `+` included, and the request rebuilds;
            # a transform the normaliser undoes (fullwidth, decision 0021) reaches it as the value itself.
            value = records.get_bytes(a, "recorded")
            t = by_name[a["transform"]]
            want = value if t.undone else t(value, augment._rng(a["of"], a["transform"] + "/transform"))
            self.assertEqual(augment.payload_of(r), want)
            self.assertEqual(replay.check_variant(r, replay.variant_request(raw, r)), [])
        self.assertIn(b"bob' AND x LIKE '%a+b%", {records.get_bytes(r["augment"], "recorded") for r in recs})
        # check refuses a value that is not the recorded one, and a missing one.
        bad = [dict(r, augment=dict(r["augment"])) for r in recs]
        bad[0]["augment"]["recorded"] = "other"
        del bad[1]["augment"]["recorded"]
        records.write_jsonl_gz(path, bad)
        errors = [e for e in augment.check_files(self.m, self.work, "public") if "recorded value" in e]
        self.assertEqual(len(errors), 2, errors)

        # The prefilter count takes the named fields, also of a request the prefilter cleared as a whole.
        copy = self.tmp / "cleared.jsonl.gz"
        split_test = read(self.work / "split" / "test.jsonl.gz")
        for r in split_test:
            if r["id"].endswith("/user"):
                r["fields"] = [dict(f, windows=[0, 0]) for f in r["fields"]]
                r["windows"] = 0
        records.write_jsonl_gz(copy, split_test)
        side = {}
        _attacks, cleared, fields = evaluate._attack_sets(raw, copy, "attack-test", side)
        self.assertEqual((cleared, fields), (1, 2))
        self.assertEqual(side["attack_fields"]["sqlmap"],
                         {"requests": 3, "found": 2, "cleared": 1, "not_found": {"nothing differs": 1}})

    def test_recorded_values_are_capped(self):
        S = "attack-lab-test"
        words = ("alpha", "bravo", "charlie", "delta", "echo")
        self.add_ingest({"attack-lab": [], "attack-lab-benign": [], S: [
            self.request(S, "sqlmap", w, "sqli", "mutillidae", self.q(user=f"{w}{self.SQL}")) for w in words]})
        extract.run(self.m, self.work)
        split.run(self.m, self.work, "public", 0)
        with unittest.mock.patch.object(augment, "RECORDED_CAP", 2):
            rep = augment.run(self.m, self.work)["test_evasion"]
        self.assertEqual(rep["recorded_values"], {"sqlmap/sqli": {"distinct": 5, "used": 2}})
        self.assertEqual(rep["attacks"], 2)


class AttackLabGroups(AttackLabBase):
    """Issue #117: every (tool, class) allowed in training reaches train and validation,
    while the held-out targets reach only test."""

    PAIRS = (("ghauri", "sqli", "dvwa"), ("commix", "cmdi", "juice"), ("ffuf", "cmdi", "sink"),
             ("ffuf", "xxe", "sink"), ("ffuf", "other_attack", "sink"), ("xsstrike", "xss", "webgoat"),
             ("nuclei", "traversal", "dvwa"), ("payload-xxe", "xxe", "sink"))
    PER_PAIR = 40

    def setUp(self):
        super().setUp()
        # Words of letters g-z only, so deduplication folds none of them (digits, hex).
        syll = ("go", "ki", "lu", "mo", "ny", "po", "ru", "su", "tu", "vo", "wi", "zy")
        words = [a + b + c for a in syll for b in syll for c in syll]
        lab, test, n = [], [], 0
        for tool, cls, target in self.PAIRS:
            for _ in range(self.PER_PAIR):
                w = words[n]
                n += 1
                lab.append(self.request("attack-lab", tool, f"e{n}", cls, target, f"/{cls}?q={w}+%27{w}%3C{w}"))
            # One request repeated, as a tool sends it every round: one key, one bucket.
            # The quote keeps a field flagged: prefilter version 2 clears the plain path.
            lab += [self.request("attack-lab", tool, f"r{n}-{k}", cls, target, f"/{cls}?again={words[n]}%27")
                    for k, target in enumerate(("dvwa", "juice"))]
            n += 1
            test.append(self.request("attack-lab-test", tool, f"t{n}", cls, "mutillidae", f"/{cls}?t={words[n]}"))
            n += 1
        self.add_ingest({"attack-lab": lab, "attack-lab-test": test})
        extract.run(self.m, self.work)

    def test_every_tool_class_on_both_sides(self):
        rep = split.run(self.m, self.work, "public")
        self.assertEqual(split.check(self.m, self.work), [])
        self.assertEqual(rep["groups"]["group_buckets"], split.GROUP_BUCKETS)
        self.assertIn("<source>/<tool>/<class>/b<bucket>", rep["groups"]["attack_lab"])
        self.assertEqual(rep["tool_classes_without_validation"], [])
        self.assertEqual(rep["tool_classes_without_train"], [])
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        self.assertEqual(doc["report"]["groups"], rep["groups"])
        out = {s: read(self.work / "split" / f"{s}.jsonl.gz") for s in split.SPLITS}
        for s in ("train", "validation"):
            got = {(split.tool_of(r), r["label"]) for r in out[s] if r["source"] == "attack-lab"}
            self.assertEqual(got, {(t, c) for t, c, _ in self.PAIRS}, s)
            # The target hold-out: held-out applications never reach train or validation.
            self.assertNotIn("attack-lab-test", {r["source"] for r in out[s]}, s)
        self.assertEqual(len([r for r in out["test"] if r["source"] == "attack-lab-test"]), len(self.PAIRS))
        # A repeated request (one key, two targets) lands on one side only.
        again = {r["dedup_key"] for r in read(self.work / "extract" / "attack-lab.jsonl.gz")
                 if "/r" in r["id"]}
        self.assertEqual(len(again), len(self.PAIRS))
        keys = {s: {r["dedup_key"] for r in out[s]} for s in ("train", "validation")}
        for k in again:
            self.assertEqual((k in keys["train"]) + (k in keys["validation"]), 1)
        # Deterministic.
        first = {p.name: p.read_bytes() for p in (self.work / "split").glob("*.gz")}
        split.run(self.m, self.work, "public")
        self.assertEqual(first, {p.name: p.read_bytes() for p in (self.work / "split").glob("*.gz")})

    def test_validation_cap(self):
        self.assertEqual((split.validation_cap(1000, 10), split.validation_cap(1000, 0),
                          split.validation_cap(1000, 100)), (111, 0, 1000))
        rep = split.run(self.m, self.work, "public", 40, tool_class_cap=10)
        self.assertEqual(split.check(self.m, self.work), [])
        cap = rep["tool_class_cap"]
        self.assertEqual(cap["validation_cap"], 6)  # 10 x 40 / 60
        self.assertEqual(json.loads((self.work / "split" / "stage.json").read_text())["report"]["tool_class_cap"],
                         cap)
        validation = read(self.work / "split" / "validation.jsonl.gz")
        lab = [r for r in validation if r["source"] == "attack-lab"]
        per_pair = {}
        for r in lab:
            per_pair.setdefault(f"{split.tool_of(r)}/{r['label']}", []).append(r["id"])
        self.assertTrue(any(v["dropped"] for v in cap["validation_pairs"].values()), cap["validation_pairs"])
        self.assertEqual(rep["splits"]["validation"]["dropped_by_cap"],
                         sum(v["dropped"] for v in cap["validation_pairs"].values()))
        for pair, v in cap["validation_pairs"].items():
            self.assertEqual(len(per_pair.get(pair, [])), v["kept"], pair)
            self.assertLessEqual(v["kept"], 6)
        # Every pair still reaches validation.
        self.assertEqual(set(per_pair), {f"{t}/{c}" for t, c, _ in self.PAIRS})
        # Kept: the lowest SHA-256 of their id, as for the train cap.
        groups = {split.split_group(r) for r in lab}
        extracted = read(self.work / "extract" / "attack-lab.jsonl.gz")
        dropped = [r for r in extracted if split.split_group(r) in groups and r["id"] not in {x["id"] for x in lab}]
        self.assertTrue(dropped)
        h = lambda i: hashlib.sha256(i.encode()).hexdigest()  # noqa: E731
        for r in dropped:
            pair = f"{split.tool_of(r)}/{r['label']}"
            self.assertGreater(h(r["id"]), max(h(i) for i in per_pair[pair]), r["id"])
        # A test request equal to a capped validation record is still dropped from test.
        d = dropped[0]
        method, target, headers, body, state = records.request_parts(
            next(r for r in read(self.work / "ingest" / "attack-lab.jsonl.gz") if r["id"] == d["id"]))
        twin = records.request_record(id=f"attack-lab-test/{self.RUN}/sqlmap/twin", source="attack-lab-test",
                                      licence="own", label=d["label"], group=f"{self.RUN}/mutillidae",
                                      method=method, target=target,
                                      headers=[(b"Host", b"mutillidae.lab.test")], body=body or b"",
                                      body_state=state)
        tests = read(self.work / "ingest" / "attack-lab-test.jsonl.gz")
        self.add_ingest({"attack-lab-test": tests + [twin]})
        extract.run(self.m, self.work)
        self.assertIn(d["dedup_key"], {r["dedup_key"] for r in read(self.work / "extract" / "attack-lab-test.jsonl.gz")})
        split.run(self.m, self.work, "public", 40, tool_class_cap=10)
        test = read(self.work / "split" / "test.jsonl.gz")
        self.assertNotIn(f"attack-lab-test/{self.RUN}/sqlmap/twin", {r["id"] for r in test})
        self.assertNotIn(d["dedup_key"], {r["dedup_key"] for r in test})
        # check catches a validation over its cap.
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        doc["report"]["tool_class_cap"]["validation_cap"] = 1
        stage.write_stage(self.work, "split", self.m, doc["inputs"], doc["report"])
        self.assertTrue(any(e.startswith("validation: ") and "the cap is 1" in e
                            for e in split.check(self.m, self.work)))

    def test_missing_sides_come_from_written_records(self):
        # A validation cap of 0 (1 x 40 // 60) empties validation of every pair,
        # although the groups gave each pair a validation group.
        rep = split.run(self.m, self.work, "public", 40, tool_class_cap=1)
        self.assertEqual(rep["tool_class_cap"]["validation_cap"], 0)
        pairs = sorted({f"{t}/{c}" for t, c, _ in self.PAIRS})
        self.assertEqual(rep["tool_classes_without_validation"], pairs)
        self.assertEqual(rep["tool_classes_without_train"], [])
        # Classes still in validation from the payload list are not listed.
        validation = read(self.work / "split" / "validation.jsonl.gz")
        self.assertEqual(rep["classes_without_validation"],
                         sorted({c for _, c, _ in self.PAIRS} - {r["label"] for r in validation}))

    def test_check_catches_a_bucket_on_both_sides(self):
        split.run(self.m, self.work, "public")
        train = read(self.work / "split" / "train.jsonl.gz")
        validation = read(self.work / "split" / "validation.jsonl.gz")
        v = next(r for r in validation if r["source"] == "attack-lab")
        t = next(r for r in train if r["source"] == "attack-lab")
        # A validation record whose key puts it in a train bucket.
        records.write_jsonl_gz(self.work / "split" / "validation.jsonl.gz",
                               [dict(v, label=t["label"], id=t["id"].rsplit("/", 1)[0] + "/moved",
                                     dedup_key=t["dedup_key"])] + validation)
        doc = json.loads((self.work / "split" / "stage.json").read_text())
        stage.write_stage(self.work, "split", self.m, doc["inputs"], doc["report"])
        errors = split.check(self.m, self.work)
        self.assertTrue(any("in both train and validation" in e for e in errors), errors)


class BinaryBodies(Base):
    """Attack payloads inside generated binary files, and the probe set (shrike_training/bodies.py, issue #217)."""

    PAYLOADS = [b"' OR '1'='1' -- ", b"<script>alert(1)</script>", b"../../../../etc/passwd", b"; cat /etc/passwd | id",
                b"%3Csvg/onload=alert(1)%3E", b"x" * 290 + b"<img src=x onerror=alert(1)>"]

    def test_windows_hold_what_is_scored(self):
        from shrike_training import windows

        for n in (0, 1, 255, 256, 257, 448, 449, 1599, 1600, 1601, 1793, 5000, 70000):
            value = bytes(i * 7 % 251 | 128 if i % 3 else 39 for i in range(n))
            rows = shrike_core.tokens("body_raw", value, shrike_core.PREFILTER_VERSION)
            starts = windows.starts(n)
            if rows:
                self.assertEqual([bytes(t for t in r[1:] if t < 256) for r in rows], [value[s:s + 256] for s in starts], n)
            covered = {p for s in starts for p in range(s, min(s + 256, n))}
            self.assertEqual(len(covered) == n, n <= 1600 or n == 0, n)
        self.assertEqual(windows.payload_windows(5000, 2000, 20), ([], []))
        self.assertEqual(windows.payload_windows(1000, 250, 20), ([1], [0]))
        self.assertEqual(windows.payload_windows(100, 0, 100), ([0], []))

    def test_text_areas_keep_the_file_readable_and_the_text_unaltered(self):
        import gzip
        import io
        import random
        import zipfile

        from shrike_training import binfiles, hardneg

        text = b"<b>A 'quoted' (note)</b>; x=1"
        for kind in binfiles.TEXT_AREAS:
            for i in range(10):
                data = binfiles.MAKE[kind](random.Random(i), hardneg.NAME_WORDS)
                for end in (False, True):
                    out = binfiles.with_text(kind, data, text, end)
                    self.assertEqual(out.count(text), 1, kind)
                    self.assertEqual(out[:3], data[:3])
                    if kind in ("zip", "docx", "xlsx"):
                        self.assertIsNone(zipfile.ZipFile(io.BytesIO(out)).testzip())
                    elif kind == "gzip":
                        self.assertEqual(gzip.decompress(out), gzip.decompress(data))
                    elif kind == "pdf":
                        xref = int(out.split(b"startxref\n")[1].split(b"\n")[0])
                        self.assertTrue(out[xref:].startswith(b"xref\n"))
                        for n, at in enumerate(re.findall(rb"(\d{10}) 00000 n", out[xref:]), 1):
                            self.assertTrue(out[int(at):].startswith(b"%d 0 obj" % n))
                    elif kind == "sqlite":
                        self.assertEqual(len(out), len(data))

    def _records(self):
        import io
        from unittest import mock

        from shrike_training import windows

        values = []
        for i, p in enumerate(self.PAYLOADS):
            values.append(({"id": f"s/{i}", "source": "payloadsallthethings", "licence": "MIT", "label": "xss", "group": f"g{i}"}, p))
        with windows.TokenTable(self.work / "t.tokens.gz", shrike_core.PREFILTER_VERSION) as table, \
                mock.patch.object(bodies, "PER_CLASS", 60), mock.patch.object(bodies, "COPIES", 10):
            return [r for r in bodies.training_records(values, table) if r]

    def test_training_payloads_are_verbatim_and_scored(self):
        from shrike_training import windows

        self.work.mkdir(parents=True, exist_ok=True)
        got = self._records()
        self.assertGreater(len(got), 50)
        self.assertEqual({r["fields"][r["payload_fields"][0]]["kind"] for r in got}, {"body_raw", "multipart"})
        wanted = {shrike_core.decode("body_raw", p) for p in self.PAYLOADS}
        for r in got:
            self.assertIn(augment.payload_of(r), wanted)
            f = r["fields"][r["payload_fields"][0]]
            value, a, w = records.get_bytes(f, "decoded"), r["augment"], r["payload_windows"]
            self.assertTrue(w["holding"])
            starts = windows.starts(len(value))
            self.assertEqual(f["windows"][1], len(starts))
            for i in w["holding"]:
                part = min(starts[i] + 256, a["payload_offset"] + a["payload_length"]) - max(starts[i], a["payload_offset"])
                self.assertGreaterEqual(part, min(a["payload_length"], windows.PAYLOAD_PART))

    def test_only_windows_with_the_payload_get_the_class(self):
        from shrike_training import data

        self.work.mkdir(parents=True, exist_ok=True)
        rec = next(r for r in self._records()
                   if r["fields"][r["payload_fields"][0]]["windows"][1] > len(r["payload_windows"]["holding"]) + 2)
        path = self.work / "t.jsonl.gz"
        records.write_jsonl_gz(path, [rec])
        _table, labels_, _rep = data.load(path, shrike_core.SEQUENCE_LENGTH, self.manifest())[:3]
        start, count = rec["fields"][rec["payload_fields"][0]]["windows"]
        w = rec["payload_windows"]
        xss = data.CLASSES.index("xss")
        for i in range(count):
            self.assertEqual(int(labels_[start + i]), xss if i in w["holding"] else -1 if i in w["touching"] else 0, i)

    def test_probe_payloads_are_not_in_train_and_each_has_a_clean_twin(self):
        values = [(f"t/{i}", "nuclei", p) for i, p in enumerate(self.PAYLOADS)]
        got = list(bodies.probe_records({"probe": {"xss": values}}))
        cells = len(bodies.CELLS) + 2
        self.assertEqual(len(got), 2 * cells * bodies.PROBE_PER_CELL["probe"])
        self.assertNotIn(None, got)
        wanted = {shrike_core.decode("body_raw", p) for p in self.PAYLOADS}
        for r in got:
            p = r["probe"]
            method, target, headers, body, state = records.request_parts(r)
            fields, _partial = shrike_core.normalise(method, target, headers, body, state)
            text = bodies.probe_payload(r)
            self.assertEqual(r["label"], "xss" if p["twin"] == "attack" else "benign")
            self.assertEqual(text in wanted, p["twin"] == "attack")
            self.assertEqual(any(text in d for _k, _n, _raw, d in fields), p["place"] != "file part")
        pairs = list(zip(got[::2], got[1::2]))
        for a, c in pairs:
            self.assertEqual([a["probe"][k] for k in ("size", "place", "of")], [c["probe"][k] for k in ("size", "place", "of")])
            self.assertEqual((a["probe"]["twin"], c["probe"]["twin"]), ("attack", "clean"))
        s = bodies.summary([r["probe"] for r in got], [r["probe"]["twin"] == "attack" for r in got])["probe"]
        n = (cells - len(bodies.NOT_INSPECTED)) * bodies.PROBE_PER_CELL["probe"]
        self.assertEqual(s["all"]["all inspected"], {"attacks": n, "blocked": n, "clean": n, "clean_blocked": 0})

    def test_values_ordinary_in_a_file_are_left_out(self):
        for v in (b"'", b"../", b"https://example.org/a?b=c", b"//example.org", b"www.example.org:80/", b"example.org",
                  b"image01.php", b"View Details'", b"'TESTING", b"user-info.php;"):
            self.assertFalse(bodies.usable(v), v)
        for v in self.PAYLOADS + [b"www/../../../etc/passwd", b"WEB-INF\\web.xml", b"/etc/passwd", b"c:/windows/win.ini"]:
            self.assertTrue(bodies.usable(v), v)

    def test_probe_set_comes_from_recorded_test_attacks_without_commix_or_bodies(self):
        # The test requests with a raw binary body are never a source: only one parameter, form, JSON or text part.
        def rec(i, kind, value, tool="ghauri"):
            f = [(kind, b"q", value)]
            return {"id": f"attack-lab-test/run/{tool}/{i}", "source": "attack-lab-test", "licence": "own", "label": "xss",
                    "group": f"run/{tool}/mutillidae/x", "fields": [
                        records.put_bytes(records.put_bytes({"kind": k}, "name", n), "decoded", d) | {"windows": [0, 1]}
                        for k, n, d in f], "payload_fields": None, "windows": 1}

        # Three of the lists' usual shapes: payload hashes fold numbers, so `alert(1)` and `alert(2)` are one payload.
        a, b, c = b"<script>alert(1)</script>", b"<svg/onload=alert(1)>", b"<img src=x onerror=alert(1)>"
        self.work.mkdir(parents=True, exist_ok=True)
        path = self.work / "test.jsonl.gz"
        records.write_jsonl_gz(path, [rec(0, "query", a), rec(1, "body_raw", b), rec(2, "form", c), rec(3, "form", a), rec(4, "form", b, "commix")])
        got = bodies.test_payloads(path, {augment.payload_hash(c)})
        self.assertEqual({v for vs in got.values() for _i, _t, v in vs}, {a})

    def test_harmless_texts_hold_no_attack_and_files_alike(self):
        # The family puts harmless text where the attacks go, through the same function.
        from shrike_training import hardneg

        texts, hows = 0, set()
        for i in range(400):
            rng = hardneg._rng("probe-test", i)
            text = hardneg.harmless_text(rng, rng.randrange(8, 300))
            for m in (b"<script", b"onerror", b"union", b"..", b"/etc/", b"passwd", b"sleep(", b"{{", b"<!", b"$(", b"`", b"://127"):
                self.assertNotIn(m, text.lower())
            made = hardneg.file_with_text(rng, text)
            if made:
                texts += 1
                hows.add(made[3])
                self.assertEqual(shrike_core.decode("body_raw", made[1])[made[2]:made[2] + len(text)], text)
        self.assertGreater(texts, 350)
        self.assertEqual(hows, {"text area", "between bytes"})


class HardNegatives(Base):
    """The generated hard-negatives source (shrike_training/hardneg.py)."""

    def test_generated_ingested_and_extracted(self):
        import yaml

        from shrike_training import hardneg

        with open(fixtures.REAL_MANIFEST, encoding="utf-8") as f:
            real = {s["name"]: s for s in yaml.safe_load(f)["sources"]}
        with open(self.manifest_path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        doc["sources"] += [real[n] for n in ("hard-negatives", "postgres-docs", "tldr-pages")]
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f, sort_keys=False)
        m = Manifest(self.manifest_path)
        rep = ingest.run(m, self.raw, self.work, ["hard-negatives"])["report"]["sources"]["hard-negatives"]
        self.assertEqual(rep["records"], sum(hardneg.COUNTS.values()))
        self.assertEqual(rep["generator"]["version"], hardneg.GENERATOR_VERSION)
        first = (self.work / "ingest" / "hard-negatives.jsonl.gz").read_bytes()
        ingest.run(m, self.raw, self.work, ["hard-negatives"])
        self.assertEqual((self.work / "ingest" / "hard-negatives.jsonl.gz").read_bytes(), first, "deterministic")
        recs = read(self.work / "ingest" / "hard-negatives.jsonl.gz")
        self.assertEqual({r["label"] for r in recs}, {"benign"})
        for r in recs:
            method, target, headers, body, _state = records.request_parts(r)
            blob = b" ".join([target, body or b""] + [v for _k, v in headers]).lower()
            # Nothing an XXE payload carries, and nothing of the held-out application.
            for marker in (b"<!doctype", b"<!entity", b"system \"", b"file:", b"remote.php", b"nc_token",
                           b"requesttoken", b"nextcloud", b"../"):
                self.assertNotIn(marker, blob, r["id"])
        rep = extract.run(m, self.work)["report"]["sources"]["hard-negatives"]
        self.assertGreater(rep["written"], 1000)
        kinds = {f["kind"] for r in read(self.work / "extract" / "hard-negatives.jsonl.gz") for f in r["fields"]
                 if f["windows"][1]}
        self.assertTrue({"body_raw", "cookie", "header", "query", "form", "json"} <= kinds, kinds)

    def test_identifiers_never_hold_a_canary(self):
        # Issue #125: the family teaches slash-separated identifiers as values; evaluate's canaries
        # (real tz database names) must stay unseen, so no generated value may be one.
        import random

        from shrike_training import canaries, hardneg

        names = set(canaries.timezones())
        self.assertIn("America/Mexico_City", names)
        self.assertGreater(len(names), 400)
        values = [hardneg.identifier(random.Random(i)) for i in range(20_000)]
        self.assertEqual(names & set(values), set())
        self.assertTrue(all("/" in v and not v.startswith("/") for v in values))
        # Nothing a traversal or injection payload carries, so the family cannot teach the model to clear one.
        markers = ("..", "\\", ":", "%", "~", "//", ";", "|", "'", '"', "`", "$", "<", ">", "&", "=", "{", "}",
                   "etc/", "passwd", "win.ini", "web-inf", "proc/", "bin/", ".php", ".cgi", ".asp", ".jsp", ".conf",
                   ".xml", ".ini", "http")
        for v in values:
            low = v.lower()
            for m in markers:
                self.assertNotIn(m, low, v)
        # Owners of `owner/repo` have no dots (no host-and-path shape).
        self.assertFalse([v for v in values if re.match(r"^[a-z0-9_-]+\.[a-z0-9_.-]+/", v)])
        for i in range(hardneg.COUNTS["identifiers"]):
            _method, target, headers, body, _state = hardneg.identifiers(i)
            blob = urllib.parse.unquote(" ".join([target, body.decode()] + [v for _k, v in headers]))
            for name in names:
                self.assertNotIn(name, blob, i)

    def _family_values(self, family):
        """Every value an identifiers, folders or referers request carries: parameters, JSON, Referer, Origin."""
        from shrike_training import hardneg

        out = []
        for i in range(hardneg.COUNTS[family]):
            _method, target, headers, body, _state = hardneg.FAMILIES[family](i)
            if "?" in target:
                out += [v for _k, v in urllib.parse.parse_qsl(target.split("?", 1)[1])]
            ctype = dict(headers).get("Content-Type", "")
            if ctype.startswith("application/json"):
                out += [v for v in json.loads(body).values()]
            elif ctype.startswith("application/x-www-form-urlencoded"):
                out += [v for k, v in urllib.parse.parse_qsl(body.decode()) if k != "csrf_token"]
            out += [v for k, v in headers if k in ("Referer", "Origin")]
        return out

    def test_benign_test_folder_names_are_held_out(self):
        # The benign test set (Nextcloud) carries the folder names its persona and its seed create; no generated
        # request of any family may hold one, or a stem or singular of one, anywhere (target, body, header names
        # and values, raw or percent-decoded) and in any case, or that set stops measuring unseen names. The lists must cover what the lab sends: a new folder there
        # fails here until HELD_OUT_NAMES has it.
        import ast
        import random

        from shrike_training import hardneg

        personas = fixtures.TRAINING.parent / "labs" / "benign" / "personas"
        sent = set()
        for name in ("lab_traffic.py", "seed.py"):
            for node in ast.walk(ast.parse((personas / name).read_text(encoding="utf-8"))):
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, ast.For):
                    targets, value = [node.target], node.iter
                else:
                    continue
                if not any(isinstance(t, ast.Name) and t.id == "folder" for t in targets):
                    continue
                for sub in ast.walk(value):
                    if isinstance(sub, ast.List):
                        sent |= {e.value for e in sub.elts if isinstance(e, ast.Constant)}
        self.assertTrue({"Uploads", "Účty"} <= sent, sent)
        self.assertLessEqual(sent, set(hardneg.HELD_OUT_NAMES))
        for name in hardneg.HELD_OUT_NAMES:
            self.assertTrue(hardneg.held_out(name), name)
        for word in ("Project", "receipt", "PHOTO", "Notes", "upload", "Reise"):
            self.assertTrue(hardneg.held_out(word), word)
        values = [hardneg.identifier(random.Random(i)) for i in range(5000)]
        values += [hardneg.folder(random.Random(i)) for i in range(5000)]
        values += [hardneg.etc_zone(random.Random(i)) for i in range(2000)]
        values += [hardneg.page_url(random.Random(i)) for i in range(5000)]
        for family in ("identifiers", "folders", "referers"):
            values += self._family_values(family)
        self.assertEqual(set(hardneg.FAMILIES), set(hardneg.COUNTS))
        for family, count in hardneg.COUNTS.items():
            for i in range(count):
                method, target, headers, body, _state = hardneg.FAMILIES[family](i)
                text = "\n".join([method, target, body.decode("utf-8", "replace")] + [f"{k}: {v}" for k, v in headers])
                values += [text, urllib.parse.unquote(text), urllib.parse.unquote_plus(text)]
        for v in values:
            low = v.lower()
            for stem in hardneg.HELD_OUT_STEMS:
                self.assertNotIn(stem, low, v[:300])

    def test_lab_file_storage_shares_nothing_with_the_benign_test_set(self):
        # The lab's file-storage hosts are planned training data (an unlabelled transfer set, #296); Nextcloud is the
        # benign test set. Their folders, file names and file contents come from labdata's own storage vocabulary and
        # storage_file, never from a_file or LANG_WORDS (what the Nextcloud persona uses), carry no held-out stem and
        # none of a_file's name suffixes, and share no 32-byte piece with a_file's files.
        import ast
        import random
        import sys

        from shrike_training import hardneg

        personas = fixtures.TRAINING.parent / "labs" / "benign" / "personas"
        sys.path.insert(0, str(personas))
        try:
            import labdata
        finally:
            sys.path.remove(str(personas))
        lab = {w.lower() for ws in labdata.LANG_WORDS.values() for w in ws if len(w) >= 4}
        storage = [w.lower() for w in labdata.STORAGE_WORDS] + [f.lower() for f in labdata.STORAGE_FOLDERS]
        for w in storage:
            self.assertFalse(hardneg.held_out(w), w)
            self.assertFalse([v for v in lab if v in w or w in v], w)
        self.assertFalse(set(labdata.STORAGE_FOLDERS) & set(hardneg.HELD_OUT_NAMES))

        # The code of the flows and the seeding: no call to the shared generators, no held-out stem or a_file
        # suffix in any string.
        shared = {"a_file", "words", "sentence", "paragraph", "markdown", "search_query", "q", "ascii_slug"}
        flows = {"lab_traffic.py": {"__init__", "put_local_files", "rclone", "dufs_web", "files_web", "dav_client",
                                    "filer_api"},
                 "seed.py": {"seed_file_browser", "seed_storage"}}
        seed_tree = ast.parse((personas / "seed.py").read_text(encoding="utf-8"))
        buckets = [n.value for n in seed_tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "BUCKETS" for t in n.targets)]
        self.assertEqual(len(buckets), 1)
        for b in ast.literal_eval(buckets[0]):
            self.assertFalse(hardneg.held_out(b), b)
            self.assertFalse([v for v in lab if v in b.lower()], b)
        for name, functions in flows.items():
            for fn in ast.walk(ast.parse((personas / name).read_text(encoding="utf-8"))):
                if not (isinstance(fn, ast.FunctionDef) and fn.name in functions):
                    continue
                if fn.name == "__init__":
                    # Only the sync folder of the persona's constructor belongs to file storage.
                    nodes = [n.value for n in ast.walk(fn) if isinstance(n, ast.Assign)
                             and any(isinstance(t, ast.Attribute) and t.attr == "syncdir" for t in n.targets)]
                    if not nodes:
                        continue  # another class's constructor
                else:
                    nodes = [fn]
                functions.discard(fn.name)
                for node in (c for n in nodes for c in ast.walk(n)):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, shared, (name, fn.name))
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        for word in re.findall(r"[^\W\d_]+", node.value):
                            self.assertFalse(hardneg.held_out(word), (fn.name, node.value))
                        self.assertNotRegex(node.value, r"\(copy\)|_final", fn.name)
            self.assertFalse(functions, name)

        # Generated names and contents. Seeds apart from a_file's below: one seed gives both makers the same random
        # bytes, which no persona or seed run does (they draw both from one stream).
        made = [labdata.storage_file(random.Random(10**6 + i)) for i in range(3000)]
        names = [m[0] for m in made] + [labdata.storage_slug(random.Random(i)) for i in range(3000)]
        for n in names:
            self.assertFalse(hardneg.held_out(n), n)
            self.assertNotRegex(n, r"\(copy\)|_final|-\d{1,2}\.", n)
        fixed = re.compile(rb"^[0-9 nf\n]+$|(.)\1{15}|0 65535 f|0 obj\n|endobj\n|startxref\n|\nendstream", re.S)
        lab_files = [labdata.a_file(random.Random(i))[1] for i in range(400)]
        pieces = {d[p:p + 32] for d in lab_files for p in range(0, min(len(d), 4000) - 31)}
        pieces = {p for p in pieces if not fixed.search(p)}
        self.assertGreater(len(pieces), 1000)
        for _name, body, _ctype in made[:1000]:
            shared_pieces = {body[p:p + 32] for p in range(0, min(len(body), 4000) - 31)} & pieces
            self.assertFalse(shared_pieces, _name)

    def test_folders_are_plain_folder_names(self):
        # Leading-slash folder names as values (0.4.0 blocked `/Uploads`), and nothing a traversal or
        # injection payload carries, so the family cannot teach the model to clear one.
        import random

        from shrike_training import hardneg

        values = [hardneg.folder(random.Random(i)) for i in range(20_000)] + self._family_values("folders")
        folders = [v for v in values if v.startswith("/")]
        self.assertGreater(len(folders), 1000)
        names = r"[A-Za-z][A-Za-z0-9 _-]*"
        targets = {"etc", "passwd", "shadow", "proc", "bin", "sbin", "var", "usr", "boot", "sys", "dev", "root",
                   "home", "tmp", "opt", "windows", "winnt", "system32", "web-inf", "cgi-bin", "admin", "config",
                   "upload", "uploads"}
        for v in folders:
            self.assertRegex(v, rf"^(/{names})+/?$")
            # Issue #142: lower-case absolute paths are the shape of real traversal targets (`/root/.ssh/id_rsa`);
            # 0.5.0 learned them as benign from version 3's lower-case folders.
            for seg in v.strip("/").split("/"):
                self.assertTrue(seg[0].isupper(), v)
            self.assertNotIn("//", v)
            for seg in v.strip("/").split("/"):
                self.assertNotIn(seg.lower(), targets, v)

    def test_referers_are_ordinary_pages_on_invented_hosts(self):
        # Referer and Origin headers and URL values ending in script and index pages (0.3.0 scored a
        # referer to `…/index.php` as an attack): invented hosts under reserved top-level domains, never
        # a lab host, an IP address or localhost, and no payload characters. Parameter names are not model
        # input, so this value shape is what keeps open-redirect and SSRF values out of the family.
        import random

        from shrike_training import hardneg

        urls = [hardneg.page_url(random.Random(i)) for i in range(20_000)]
        urls += [v for v in self._family_values("referers") if "://" in v]
        self.assertGreater(len(urls), 21_000)
        pages = set(hardneg.SCRIPT_PAGES)
        seen = set()
        for u in urls:
            parts = urllib.parse.urlsplit(u)
            self.assertIn(parts.scheme, ("http", "https"), u)
            host = parts.hostname
            self.assertIn(host.rsplit(".", 1)[1], hardneg.RESERVED_TLDS, u)
            self.assertNotRegex(host, r"(^|\.)lab\.test$|localhost|^[0-9.]+$", u)
            self.assertRegex(host, r"^[a-z0-9.-]+$", u)
            self.assertFalse(parts.username or parts.port or parts.fragment, u)
            if parts.path:
                page = "/" + parts.path.rsplit("/", 1)[1]
                self.assertIn(page, pages, u)
                seen.add(page)
                self.assertRegex(parts.path, r"^(/[a-z]+)*/[a-z]*(\.[a-z]+)?$", u)
            self.assertRegex(parts.query, r"^([a-z]+=[A-Za-z0-9]+)?$", u)
            low = u.lower()
            for m in ("..", "'", '"', "<", ">", "`", "$", ";", "|", "{", "}", "%", "\\", "@", "etc/", "passwd",
                      "file:", "javascript:", "data:", "remote.php", "nextcloud", "redirect", "example"):
                self.assertNotIn(m, low, u)
        self.assertGreater(len(seen), 20)
        self.assertEqual(set(hardneg.RESERVED_TLDS), {"test", "invalid"})

    def test_opaque_paths_teach_no_traversal_or_script_shape(self):
        # Issue #270: opaque ids and percent-encoded file names in paths, never a shape an attack on paths needs.
        import collections
        import random

        from shrike_training import hardneg, probes

        kinds = collections.Counter()
        uuid = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        for i in range(hardneg.COUNTS["opaque_paths"]):
            method, target, headers, body, _state = hardneg.opaque_paths(i)
            path = target.split("?", 1)[0]
            self.assertIsNone(hardneg.path_guard(target), target)
            self.assertIn(method, ("GET", "HEAD", "DELETE", "PUT"))
            self.assertTrue(any(path.startswith(p + "/") for p in hardneg.OPAQUE_PREFIXES), path)
            segs = path.split("/")[1:]
            self.assertTrue(2 <= len(segs) <= 12, path)
            low = target.lower()
            decoded = urllib.parse.unquote(target).lower()
            for m in ("..", "%2e", "%2f", "%5c", "%00", "%25", "%u", "%c0", "%c1", "\\", "//", "\x00", "'", '"', "<", ">",
                      "`", "$", ";", "|", "{", "}", "://", "@"):
                self.assertNotIn(m, low, target)
                if m not in ("%2e", "%2f", "%5c", "%00", "%25", "%u", "%c0", "%c1"):
                    self.assertNotIn(m, decoded, target)
            for t in probes.TRAVERSAL_TARGETS:
                self.assertNotIn(t.rsplit("/", 1)[1].lower(), [x.lower() for x in urllib.parse.unquote(path).split("/")])
            for seg in segs:
                d = urllib.parse.unquote(seg)
                kinds["uuid" if uuid.match(seg) else "hex" if re.fullmatch(r"[0-9a-f]{32,64}", seg) else
                      "ulid" if re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{26}", seg) else "encoded name" if d != seg else
                      "base64url" if re.fullmatch(r"[A-Za-z0-9_-]{20,}", seg) else "other"] += 1
                for e in hardneg.SCRIPT_EXTENSIONS:
                    self.assertNotIn(e, d.lower(), target)
        for k in ("uuid", "hex", "ulid", "encoded name", "base64url"):
            self.assertGreater(kinds[k], 300, kinds)
        # The guard refuses what it must.
        for bad in ("/s/a/..", "/s/%2e%2e/x", "/s/a%2fb", "/s/a%5cb", "/s/a%00", "/s/%252e", "/s/%u002e", "/s/%c0%af",
                    "/s/%e0%80%af", "/s/%ff", "/s/x/shell.php", "/s/x.php.jpg", "/s/etc/x", "/s/passwd", "/s/.env",
                    "/s/a.htaccess", "/s//x", "/s/a\\b", "/s/run.sh", "/s/WEB-INF"):
            self.assertIsNotNone(hardneg.path_guard(bad), bad)
        self.assertIsNone(hardneg.path_guard("/s/" + hardneg.encoded_file_name(random.Random(1))))

    def test_page_referers_stay_off_the_probes(self):
        # Issue #270: page URLs on public top-level domains in Referer and Origin only, never a probe's top-level
        # domain, host or page name, and the same plain shape as `referers`.
        import random

        from shrike_training import hardneg, probes

        self.assertFalse({"com", "org", "net"} & {t.rsplit(".", 1)[-1] for t in hardneg.PUBLIC_TLDS})
        probe_files = {urllib.parse.urlsplit("http://h" + p).path.rsplit("/", 1)[1] for p in probes.REFERER_PAGES}
        self.assertEqual(probe_files, set(hardneg.PROBE_PAGE_FILES))
        urls = [hardneg.public_page_url(random.Random(i)) for i in range(20_000)]
        urls += [v for v in self._family_values("page_referers") if "://" in v]
        hosts = {urllib.parse.urlsplit(u).hostname for u in probes.referer_values()}
        pages = set(hardneg.PAGE_REFERER_PAGES)
        for u in urls:
            parts = urllib.parse.urlsplit(u)
            self.assertIn(parts.scheme, ("http", "https"), u)
            host = parts.hostname
            self.assertNotIn(host, hosts, u)
            self.assertTrue(any(host.endswith("." + t) for t in hardneg.PUBLIC_TLDS), u)
            self.assertNotRegex(host, r"(^|\.)lab\.test$|localhost|^[0-9.]+$", u)
            self.assertRegex(host, r"^[a-z0-9.-]+$", u)
            self.assertFalse(parts.username or parts.port or parts.fragment, u)
            if parts.path:
                page = "/" + parts.path.rsplit("/", 1)[1]
                self.assertIn(page, pages, u)
                self.assertNotIn(page.lstrip("/"), probe_files, u)
                self.assertRegex(parts.path, r"^(/[a-z]+)*/[a-z]*(\.[a-z]+)?$", u)
            self.assertNotIn(parts.path + ("?" + parts.query if parts.query else ""), probes.REFERER_PAGES, u)
            self.assertRegex(parts.query, r"^([a-z]+=[A-Za-z0-9]+)?$", u)
            low = u.lower()
            for m in ("..", "'", '"', "<", ">", "`", "$", ";", "|", "{", "}", "%", "\\", "@", "etc/", "passwd",
                      "file:", "javascript:", "data:", "remote.php", "nextcloud", "redirect", "example"):
                self.assertNotIn(m, low, u)
        # Headers only (#139): no URL in a target or body.
        for i in range(hardneg.COUNTS["page_referers"]):
            _m, target, headers, body, _s = hardneg.page_referers(i)
            self.assertNotIn("://", target + body.decode(), i)
            self.assertTrue(any(k == "Referer" for k, _v in headers), i)

    def test_session_tokens_are_random_bytes_only(self):
        # Issue #281: session cookies of random bytes in standard base64 with `/`, never encoded text, so the family
        # cannot teach a base64-encoded payload in a cookie as benign.
        import base64
        import random

        from shrike_training import hardneg

        values = [hardneg.session_token(random.Random(i)) for i in range(5000)]
        self.assertEqual(len(set(values)), len(values))
        for v in values:
            self.assertIsNone(hardneg.token_guard(v), v)
            raw = base64.b64decode(v + "=" * (-len(v) % 4), validate=True)
            self.assertGreaterEqual(len(raw), 16, v)
            self.assertGreaterEqual(v.count("/"), 2, v)
            self.assertNotIn("//", v)
            self.assertLess(sum(32 <= c < 127 for c in raw), 0.75 * len(raw), v)
        self.assertGreater(sum(v.endswith("=") for v in values), 300)
        self.assertGreater(sum(not v.endswith("=") for v in values), 1000)
        # The guard refuses text, however it is encoded, and what is not standard base64.
        texts = ["cat /etc/passwd", "<script>alert(1)</script>", "' OR '1'='1' -- ", "${jndi:ldap://x.test/a}",
                 "{\"user\":\"admin\",\"role\":\"root\"}", "příliš žluťoučký kůň úpěl", "O:8:\"stdClass\":0:{}",
                 "a:2:{i:0;s:4:\"test\";}", "admin:secret", "\t\r\nfoo bar"]
        for t in texts:
            for v in (base64.b64encode(t.encode()).decode(), base64.b64encode(t.encode()).decode().rstrip("=")):
                self.assertIsNotNone(hardneg.token_guard(v), t)
        for bad in ("abc_def-ghi", "not base64!", "QUJD//REVG", "a/etc/passwd", "/usr/bin/python3", "/bin/sh", "QUJD/bin/sh",
                    "x9Kq/usr/Zp4w", "AbCd/cmd/XyZw", "AbCd/tmp/XyZw", "AbCd/whoami", "AbCd/python3"):
            self.assertIsNotNone(hardneg.token_guard(bad), bad)
        cookies = headers = 0
        for i in range(hardneg.COUNTS["session_tokens"]):
            method, target, hdrs, body, _s = hardneg.session_tokens(i)
            found = [v.split("=", 1)[1] for k, c in hdrs if k == "Cookie" for v in c.split("; ")
                     if v.split("=", 1)[0] in hardneg.SESSION_COOKIES]
            self.assertTrue(found, i)
            for v in found:
                self.assertIsNone(hardneg.token_guard(urllib.parse.unquote(v)), v)
            cookies += len(found)
            for k, v in hdrs:
                if k in hardneg.SESSION_HEADERS:
                    headers += 1
                    self.assertIsNone(hardneg.token_guard(v), v)
            self.assertIn(method, ("GET", "POST", "PUT", "PATCH"))
            if target.split("?", 1)[0] != "/":
                self.assertIsNone(hardneg.path_guard(target), target)
        self.assertGreater(cookies, hardneg.COUNTS["session_tokens"])
        self.assertGreater(headers, 200)

    def test_file_names_teach_no_traversal_or_script_shape(self):
        # Issue #281: human file names (spaces, copy and version suffixes, accents) in file-storage paths, never a
        # shape an attack on paths needs; `path_guard` holds for every path and Destination.
        import collections

        from shrike_training import hardneg

        kinds = collections.Counter()
        for i in range(hardneg.COUNTS["file_names"]):
            method, target, headers, body, _s = hardneg.file_names(i)
            paths = [target] + [urllib.parse.urlsplit(v).path for k, v in headers if k == "Destination"]
            for path in paths:
                self.assertIsNone(hardneg.path_guard(path), path)
                self.assertTrue(any(path.startswith(r + "/") for r in hardneg.FILE_ROOTS), path)
                self.assertNotIn("/dav/", path)
                decoded = urllib.parse.unquote(path)
                for m in ("..", "%2e", "%2f", "%5c", "%00", "%25", "\\", "//", "\x00", '"', "'", "<", ">", "`", "$", ";", "|",
                          "{", "}", "://", "@", "?", "#"):
                    self.assertNotIn(m, path.lower(), path)
                    if m not in ("%2e", "%2f", "%5c", "%00", "%25"):
                        self.assertNotIn(m, decoded, path)
                name = decoded.rsplit("/", 1)[1]
                self.assertIn(name.rsplit(".", 1)[1], hardneg.FILE_EXTENSIONS, path)
                for e in hardneg.SCRIPT_EXTENSIONS:
                    self.assertNotIn(e, decoded.lower(), path)
            self.assertIn(method, ("GET", "HEAD", "PUT", "DELETE", "MOVE", "COPY"))
            name = urllib.parse.unquote(target).rsplit("/", 1)[1]
            kinds["space"] += " " in name
            kinds["copy"] += "copy" in name.lower()
            kinds["number"] += bool(re.search(r"\([0-9]\)", name))
            kinds["accent"] += any(ord(c) > 127 for c in name)
            kinds["version"] += bool(re.search(r"v[0-9]", name))
            kinds["raw parentheses"] += "(" in target
        for k in ("space", "copy", "number", "accent", "version", "raw parentheses"):
            self.assertGreater(kinds[k], 150, kinds)

    # The families written after the benign test set's false positives were read (issues #217 and #281).
    GUIDED = ("uploads", "base64_tokens", "upload_text", "opaque_paths", "page_referers", "session_tokens", "file_names")

    def test_uploads_are_readable_files(self):
        # Issue #217: the family stands for real uploads, so the files have to be files, not a magic number and noise.
        import gzip
        import io
        import random
        import zipfile
        import zlib

        from shrike_training import binfiles, hardneg

        magic = {"png": b"\x89PNG\r\n\x1a\n", "jpeg": b"\xff\xd8\xff", "gif": b"GIF89a", "pdf": b"%PDF-1.", "zip": b"PK\3\4",
                 "docx": b"PK\3\4", "xlsx": b"PK\3\4", "gzip": b"\x1f\x8b\x08", "mp3": b"ID3\3", "sqlite": b"SQLite format 3\0"}
        for table in (binfiles.MAKE, binfiles.MEDIA_TYPES):
            self.assertEqual(set(table), set(binfiles.FORMATS))
        for kind in binfiles.FORMATS:
            for i in range(20):
                data = binfiles.MAKE[kind](random.Random(i), hardneg.NAME_WORDS)
                self.assertEqual(data, binfiles.MAKE[kind](random.Random(i), hardneg.NAME_WORDS), kind)
                self.assertTrue(data.startswith(magic.get(kind, b"")), kind)
                if kind in ("zip", "docx", "xlsx"):
                    self.assertIsNone(zipfile.ZipFile(io.BytesIO(data)).testzip())
                elif kind == "gzip":
                    self.assertTrue(gzip.decompress(data))
                elif kind == "png":
                    pos, idat = 8, b""
                    while pos < len(data):
                        n = int.from_bytes(data[pos:pos + 4], "big")
                        body = data[pos + 4:pos + 8 + n]
                        self.assertEqual(int.from_bytes(data[pos + 8 + n:pos + 12 + n], "big"), zlib.crc32(body))
                        idat += body[4:] if body[:4] == b"IDAT" else b""
                        pos += 12 + n
                    w, h, _depth, colour = data[16:20], data[20:24], data[24], data[25]
                    w, h, ch = int.from_bytes(w, "big"), int.from_bytes(h, "big"), {0: 1, 2: 3, 3: 1, 6: 4}[colour]
                    self.assertEqual(len(zlib.decompress(idat)), h * (1 + w * ch))
                elif kind == "jpeg":
                    self.assertTrue(data.endswith(b"\xff\xd9"))
                elif kind == "pdf":
                    self.assertTrue(data[int(data.split(b"startxref\n")[1].split(b"\n")[0]):].startswith(b"xref\n"))

    def test_base64_tokens_are_random_base64_only(self):
        # Issue #217: the family teaches opaque values with `/` and `+`, never a path or a URL.
        import base64
        import random

        from shrike_training import hardneg

        values = [hardneg.base64_token(random.Random(i)) for i in range(5000)]
        self.assertEqual(len(set(values)), len(values))
        for v in values:
            self.assertGreaterEqual(len(base64.b64decode(v, validate=True)), 12)
            self.assertRegex(v, r"[/+]")
            self.assertNotIn("//", v)
            self.assertNotIn("..", v)
        self.assertGreater(sum("/" in v for v in values), 3000)
        cookies = sum(any(k == "Cookie" and "/" in v for k, v in hardneg.base64_tokens(i)[2])
                      for i in range(hardneg.COUNTS["base64_tokens"]))
        self.assertGreater(cookies, 400)

    def test_guided_families_reach_train_and_validation_with_other_values(self):
        # Calibration takes the thresholds from benign validation, so it has to see these shapes too (issue #217).
        from shrike_training import hardneg, split

        for family in self.GUIDED:
            sides = {"train": [], "validation": []}
            for i in range(hardneg.COUNTS[family]):
                _m, target, headers, body, _s = hardneg.FAMILIES[family](i)
                values = [body] + [v for k, v in headers if k == "Cookie"]
                sides[split.side(f"{family}/{i // hardneg.GROUP_SIZE}")].append((target, *values))
            self.assertGreater(len(sides["validation"]), hardneg.COUNTS[family] // 25, family)
            self.assertGreater(len(sides["train"]), hardneg.COUNTS[family] // 2, family)
            self.assertFalse(set(sides["train"]) & set(sides["validation"]), family)
            if family in ("uploads", "upload_text"):
                self.assertFalse({v[1] for v in sides["train"]} & {v[1] for v in sides["validation"]})

    def test_guided_families_copy_nothing_from_the_benign_test_set(self):
        # These families were written because of the false positives on Nextcloud (issue #217). They may share its
        # shapes, never its names, paths, headers or files. The strings come from the code that makes that traffic.
        import ast
        import random
        import sys

        from shrike_training import hardneg

        personas = fixtures.TRAINING.parent / "labs" / "benign" / "personas"
        sent = set()
        for name, functions in (("lab_traffic.py", {"cloud_web", "cloud_dav"}), ("seed.py", {"seed_nextcloud"})):
            for node in ast.walk(ast.parse((personas / name).read_text(encoding="utf-8"))):
                if isinstance(node, ast.FunctionDef) and node.name in functions:
                    functions.discard(node.name)
                    sent |= {c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            self.assertFalse(functions, name)
        # Path segments and names that belong to Nextcloud or to the lab; ordinary HTTP words are not evidence.
        words = {w for s in sent for w in re.findall(r"[A-Za-z_][A-Za-z0-9_.-]{3,}", s)}
        ours = {w for w in words if re.search(r"(?i)nextcloud|owncloud|remote|ocs|nc_|oc-|lab|requesttoken|files_sharing|"
                                              r"fileid|shareType|propfind", w)}
        self.assertTrue({"remote.php", "cloud.lab.test", "X-OC-Mtime", "files_sharing"} <= ours, ours)
        names = {n.lower() for n in ours} | {"nc_token", "nc_session_id", "nc_username", "oc_sessionpassphrase",
                                             "requesttoken", "nextcloud", "/ocs/", "/apps/files", "/dav/"}
        sys.path.insert(0, str(personas))
        try:
            import labdata
        finally:
            sys.path.remove(str(personas))
        # The lab's own file maker: no 32-byte piece of its files. What the format itself fixes is taken out first:
        # runs of one byte, PDF's lines between objects and its cross-reference table, and PNG's signature with the
        # IHDR chunk (the same 33 bytes for the same size and colour type) and the zeros of the next length.
        fixed = re.compile(rb"^[0-9 nf\n]+$|(.)\1{15}|0 65535 f|0 obj\n|endobj\n|startxref\n|\nendstream", re.S)
        lab = [labdata.a_file(random.Random(i))[1] for i in range(400)]
        pieces = {d[p:p + 32] for d in lab for p in range(0, min(len(d), 4000) - 31)}
        pieces = {p for p in pieces if not fixed.search(p)}
        pieces -= {d[p:p + 32] for d in lab if d.startswith(b"\x89PNG\r\n\x1a\n") for p in range(5)}
        self.assertGreater(len(pieces), 1000)
        for family in self.GUIDED:
            for i in range(hardneg.COUNTS[family]):
                method, target, headers, body, _s = hardneg.FAMILIES[family](i)
                head = "\n".join([method, target] + [f"{k}: {v}" for k, v in headers]).lower()
                text = head + "\n" + body.decode("latin1").lower()
                for n in names:
                    self.assertNotIn(n, head if len(n) < 5 else text, (family, i))
                windows = {body[p:p + 32] for p in range(min(len(body), 4000) - 31)}
                self.assertFalse(windows & pieces, (family, i))

    def test_no_family_puts_a_url_in_a_value(self):
        # Issue #139: parameter names are not model input, so a benign absolute URL in a query, form or JSON
        # value teaches every URL there as benign, open-redirect and SSRF targets included (0.5.0 lost 111
        # nuclei probes such as `next=https://…`). URLs stay in the Referer and Origin headers only.
        from shrike_training import hardneg

        url = re.compile(r"^\s*(?:[a-z][a-z0-9+.-]*:)?(?://|/\\|\\\\)|^\s*[a-z][a-z0-9+.-]*://", re.I)
        headers = 0
        for family, count in hardneg.COUNTS.items():
            for i in range(count):
                _method, target, hdrs, body, _state = hardneg.FAMILIES[family](i)
                values = []
                if "?" in target:
                    values += [v for _k, v in urllib.parse.parse_qsl(target.split("?", 1)[1])]
                ctype = dict(hdrs).get("Content-Type", "")
                if ctype.startswith("application/json"):
                    def walk(x):  # every string, however deeply nested
                        if isinstance(x, str):
                            yield x
                        elif isinstance(x, dict):
                            for y in x.values():
                                yield from walk(y)
                        elif isinstance(x, list):
                            for y in x:
                                yield from walk(y)
                    values += list(walk(json.loads(body)))
                elif ctype.startswith("application/x-www-form-urlencoded"):
                    values += [v for _k, v in urllib.parse.parse_qsl(body.decode())]
                for v in values:
                    self.assertNotRegex(v, url, (family, i))
                headers += sum(1 for k, v in hdrs if k in ("Referer", "Origin") and "://" in v)
        self.assertGreater(headers, hardneg.COUNTS["referers"])  # every referers request keeps its Referer

    def test_etc_zones_are_invented(self):
        # 0.4.0 read `Etc/…` canaries as the traversal target `/etc`; the family teaches the area with invented
        # names only, because every real `Etc` name is a canary.
        import random

        from shrike_training import canaries, hardneg

        names = set(canaries.timezones())
        self.assertIn("Etc/UCT", names)
        values = [hardneg.etc_zone(random.Random(i)) for i in range(20_000)]
        for v in values:
            self.assertRegex(v, r"^Etc/[A-Z][a-z]+$")
            self.assertNotIn(v, names)
        self.assertTrue(any(v.startswith("Etc/") for v in self._family_values("identifiers")))

    def test_only_test_applications_send_canary_names(self):
        # Issue #125: the benign lab personas send real tz names only to Nextcloud, whose captures are
        # test only. A persona of a training application that sent one would make the canaries seen.
        import ast

        import yaml

        from shrike_training import canaries

        names = set(canaries.timezones())
        with open(fixtures.REAL_MANIFEST, encoding="utf-8") as f:
            sources = yaml.safe_load(f)["sources"]
        cloud = [s for s in sources if "cloud.lab.test" in (s.get("hosts") or [])]
        self.assertTrue(cloud)
        self.assertEqual({s["split"] for s in cloud}, {"test"})
        persona = fixtures.TRAINING.parent / "labs" / "benign" / "personas" / "lab_traffic.py"
        tree = ast.parse(persona.read_text(encoding="utf-8"))
        found = []
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if any(n in node.value for n in names):
                        found.append(fn.name)
                        self.assertTrue(fn.name.startswith("cloud_"), (fn.name, node.value))
        self.assertTrue(found, "the Nextcloud persona sends tz names; this test should see them")


class CmdiGate(unittest.TestCase):
    """Decision 0017: the cmdi gate must pass on all cmdi requests and on those without commix."""

    ALL, WITHOUT = "Detection, cmdi, all requests", "Detection, cmdi, without commix"

    def gates(self, commix, other):
        """(gate name -> gate, gaps) for (requests, blocked) of commix and of nuclei-tags, all cmdi."""
        s, hit = evaluate.Set("attack-test"), []
        for tool, (n, blocked) in (("commix", commix), ("nuclei-tags", other)):
            for i in range(n):
                s.add({}, "cmdi", "recorded", tool)
                hit.append(i < blocked)
        hit = evaluate.np.array(hit, dtype=bool)
        attack = evaluate._detection(s, hit, hit) | {
            "per_class_without_tools": evaluate._without_tools(s, hit), "fields": 0, "fields_cleared_by_prefilter": 0}
        benign = {"false_positive_rate": 0.0, "false_positives_at_block": 0, "sources": ["x"]}
        gates, gaps = evaluate._gates({"benign": benign, "attack": attack,
                                       "evasion": {"requests": 0, "detection_at_block": None}}, 1000)
        return {g["gate"]: g for g in gates}, gaps

    def results(self, commix, other):
        g, _gaps = self.gates(commix, other)
        return g[self.ALL]["result"], g[self.WITHOUT]["result"]

    def test_one_passes_and_the_other_fails(self):
        # commix lifts cmdi to 85%; without it 70%.
        self.assertEqual(self.results((1000, 1000), (1000, 700)), ("pass", "fail"))
        # commix pulls cmdi down to 45%; without it 90%. The per-class gate fails too.
        self.assertEqual(self.results((1000, 0), (1000, 900)), ("fail", "pass"))
        g, _gaps = self.gates((1000, 0), (1000, 900))
        self.assertEqual(g["Detection per class with 500 or more samples"]["result"], "fail")

    def test_both_and_the_limit(self):
        self.assertEqual(self.results((1000, 900), (1000, 800)), ("pass", "pass"))
        self.assertEqual(self.results((1000, 700), (1000, 799)), ("fail", "fail"))

    def test_each_value_needs_500_requests(self):
        self.assertEqual(self.results((1000, 1000), (499, 499)), ("pass", "not measured"))
        self.assertEqual(self.results((1000, 1000), (500, 500)), ("pass", "pass"))
        self.assertEqual(self.results((100, 100), (399, 399)), ("not measured", "not measured"))
        g, gaps = self.gates((1000, 1000), (499, 499))
        self.assertIn("499 requests", g[self.WITHOUT]["measured"])
        self.assertTrue(any(x.startswith(self.WITHOUT) for x in gaps), gaps)


class UploadLine(unittest.TestCase):
    """Decision 0018: script uploads are the ungated `upload` line; the gates are measured with them out, and the
    report gives cmdi (with and without commix) and all classes both with them in and out."""

    def test_uploads_in_and_out(self):
        attacks, upload = evaluate.Set("attack-test"), evaluate.Set("attack-test-upload")
        a_hit, u_hit = [], []
        for tool, n, blocked in (("commix", 600, 540), ("nuclei-tags", 600, 480)):
            for i in range(n):
                attacks.add({}, "cmdi", "recorded", tool)
                a_hit.append(i < blocked)
        for i in range(400):
            upload.add({}, "cmdi" if i < 380 else "traversal", "recorded", "nuclei-tags")
            u_hit.append(False)
        a_hit, u_hit = evaluate.np.array(a_hit), evaluate.np.array(u_hit)
        attack = evaluate._detection(attacks, a_hit, a_hit) | {
            "per_class_without_tools": evaluate._without_tools(attacks, a_hit), "fields": 0,
            "fields_cleared_by_prefilter": 0,
            "upload": dict(evaluate._set_aside_report(upload, u_hit, u_hit),
                           per_class=evaluate._set_aside_per_class(upload, u_hit, u_hit)),
            "uploads_in": evaluate._uploads_in(attacks, upload, a_hit, a_hit, u_hit, u_hit)}
        both = attack["uploads_in"]
        self.assertEqual((both["requests"], both["per_class"]["cmdi"]["samples"]), (1600, 1580))
        self.assertAlmostEqual(both["detection_at_block"], 1020 / 1600)
        self.assertEqual(both["per_class_without_tools"]["cmdi"]["samples"], 980)
        self.assertAlmostEqual(both["per_class_without_tools"]["cmdi"]["rate"], 480 / 980)
        self.assertEqual(attack["upload"]["requests"], 400)
        self.assertEqual({c: v["requests"] for c, v in attack["upload"]["per_class"].items()},
                         {"cmdi": 380, "traversal": 20})
        # The gates read the attack set with the uploads out: 80% without commix passes; with them in it would not.
        benign = {"false_positive_rate": 0.0, "false_positives_at_block": 0, "sources": ["x"]}
        gates, _gaps = evaluate._gates({"benign": benign, "attack": attack,
                                        "evasion": {"requests": 0, "detection_at_block": None}}, 1000)
        g = {x["gate"]: x for x in gates}
        self.assertEqual(g["Detection, cmdi, without commix"]["result"], "pass")
        self.assertIn("600 requests", g["Detection, cmdi, without commix"]["measured"])
        md = "\n".join(evaluate._upload_lines(attack))
        self.assertIn("| cmdi without commix | 600 | 80.00% | 980 | 48.98% |", md)
        self.assertIn("| all | 1,200 | 85.00% | 1,600 | 63.75% |", md)
        self.assertIn("400 requests (cmdi 380, traversal 20)", md)


class Units(unittest.TestCase):
    def test_select_paths(self):
        files = ["a/Intruder/x.txt", "a/Intruder/FUZZDB_y.txt", "b/c/Intruders/z.txt", "a/README.md", "top.txt"]
        got = adapters.select_paths(files, ["**/Intruder/*", "**/Intruders/*", "!**/FUZZDB_*"])
        self.assertEqual(got, ["a/Intruder/x.txt", "b/c/Intruders/z.txt"])
        self.assertEqual(adapters.select_paths(files, ["*.txt"]), ["top.txt"])
        self.assertEqual(adapters.select_paths(files, ["a/**"]), files[:2] + ["a/README.md"])
        self.assertEqual(adapters.select_paths(files, None), files)

    def test_host_of(self):
        self.assertEqual(adapters.host_of(b"/", [(b"HOST", b"WP.lab.test:8080")]), "wp.lab.test")
        self.assertEqual(adapters.host_of(b"http://Git.Lab.Test/x", [(b"Host", b"other")]), "git.lab.test")
        self.assertEqual(adapters.host_of(b"/", [(b"Host", b"[::1]:80")]), "[::1]")
        self.assertIsNone(adapters.host_of(b"/", []))
        self.assertIsNone(adapters.host_of(b"/", [(b"Host", b"a.lab.test"), (b"host", b"b.lab.test")]))
        with self.assertRaises(ValueError):
            adapters.host_of(b"http://[bad/x", [])

    def test_every_class_with_two_groups_gets_validation(self):
        groups = {f"g{i}": {"benign"} for i in range(5)}
        groups.update({"x1": {"xxe"}, "x2": {"xxe"}, "s1": {"ssti"}})
        sides, moved, missing = split.assign_groups(groups, validation_percent=1)
        for label in ("benign", "xxe"):
            members = [g for g, ls in groups.items() if label in ls]
            self.assertIn("validation", {sides[g] for g in members}, label)
            self.assertIn("train", {sides[g] for g in members}, label)
        self.assertEqual(missing["classes_without_validation"], ["ssti"])
        self.assertEqual(sides["s1"], "train")
        self.assertEqual(split.assign_groups(groups, validation_percent=1), (sides, moved, missing))

    def test_every_tool_class_with_two_groups_gets_both_sides(self):
        # Issue #117: each (tool, class) of the attack lab, not only each class.
        tools = {f"lab/commix/cmdi/b{i:02d}": {"commix/cmdi"} for i in range(3)}
        tools.update({f"lab/ffuf/cmdi/b{i:02d}": {"ffuf/cmdi"} for i in range(4)})
        tools["lab/ffuf/xxe/b00"] = {"ffuf/xxe"}
        labels = {g: {t.split("/")[1]} for g, ts in tools.items() for t in ts}
        for percent in (0, 1, 99, 100):
            sides, moved, missing = split.assign_groups(labels, percent, tools)
            for pair in ("commix/cmdi", "ffuf/cmdi"):
                got = {sides[g] for g, ts in tools.items() if pair in ts}
                self.assertEqual(got, {"train", "validation"}, (percent, pair))
            self.assertEqual(missing["tool_classes_without_validation" if sides["lab/ffuf/xxe/b00"] == "train"
                                     else "tool_classes_without_train"], ["ffuf/xxe"])
            self.assertEqual(split.assign_groups(labels, percent, tools), (sides, moved, missing))

    def test_split_group(self):
        rec = {"source": "attack-lab", "id": "attack-lab/20261211T115127Z/ffuf/e1", "label": "cmdi",
               "group": "20261211T115127Z/sink", "dedup_key": "k1"}
        g = split.split_group(rec)
        self.assertRegex(g, r"^attack-lab/ffuf/cmdi/b[0-9]{2}$")
        # Equal requests (one key) share a group whatever their run, target or event.
        self.assertEqual(split.split_group(dict(rec, id="attack-lab/20270101T000000Z/ffuf/e9", group="x/dvwa")), g)
        self.assertEqual(split.split_group(rec, buckets=1), "attack-lab/ffuf/cmdi/b00")
        other = {"source": "payloadsallthethings", "id": "payloadsallthethings/a.txt:1", "label": "sqli",
                 "group": "payloadsallthethings/a.txt", "dedup_key": "k1"}
        self.assertEqual(split.split_group(other), "payloadsallthethings/a.txt")
        # The attack lab's benign baseline keeps its own group.
        benign = dict(rec, id="attack-lab-benign/20261211T115127Z/baseline/e1", source="attack-lab-benign",
                      label="benign")
        self.assertEqual(split.split_group(benign), "20261211T115127Z/sink")

    def test_dedup_folds_random_tokens(self):
        from shrike_training import dedup
        a = [("cookie", b"session", b"3f9a0c1d2e4b5a6978c0d1e2"), ("query", b"page", b"12")]
        b = [("cookie", b"session", b"77aa0c1d2e4b5a6978c0d1ff"), ("query", b"page", b"7")]
        c = [("cookie", b"session", b"3f9a0c1d2e4b5a6978c0d1e2"), ("query", b"page", b"x")]
        self.assertEqual(dedup.key(a), dedup.key(b))
        self.assertNotEqual(dedup.key(a), dedup.key(c))

    def test_bytes_roundtrip(self):
        for value in (b"plain", b"\xff\xfe", b""):
            obj = records.put_bytes({}, "v", value)
            self.assertEqual(records.get_bytes(obj, "v"), value)
        with self.assertRaises(records.RecordError):
            records.get_bytes({"v": "a", "v_base64": "YQ=="}, "v")
        with self.assertRaises(records.RecordError):
            records.value_record(id="x", source="s", licence="l", label="attack", group="g", value=b"v")


if __name__ == "__main__":
    unittest.main()
