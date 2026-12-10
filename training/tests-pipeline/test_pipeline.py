"""Tests of the W10 pipeline (training/shrike_training), end to end on fixtures.

Run: scripts/check pipeline (builds the shrike_core module first). CPU
only, a few seconds; the data is synthetic and built in a temporary
directory (fixtures.py).
"""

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
from shrike_training import adapters, cli, extract, ingest, records, split, stage  # noqa: E402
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
        code, out, err = self.cli("run", "--raw", str(self.raw), "--validation-percent", "40")
        self.assertEqual(code, 0, err)
        self.assertIn("stops at normalised fields", out)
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

    def test_client_addresses_never_reach_records(self):
        self.assertEqual(self.cli("run", "--raw", str(self.raw))[0], 0)
        for stage_name in ("ingest", "extract", "split"):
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
        self.assertEqual(run["no_host"], 1)
        self.assertGreater(run["other_source"], 0)
        pat = rep["sources"]["payloadsallthethings"]
        self.assertEqual(
            set(pat["files"]),
            {"SQL Injection/Intruder/fixture-sqli.txt", "XSS Injection/Intruders/fixture-xss.txt",
             "Directory Traversal/Intruder/fixture-traversal.txt", "Command Injection/Intruder/fixture-cmdi.txt"},
        )
        self.assertEqual(pat["files"]["SQL Injection/Intruder/fixture-sqli.txt"]["values"], 3)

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
        data = self.raw / "recordings" / "benign" / fixtures.RUNS[1] / "events.jsonl.gz"
        data.write_bytes(data.read_bytes() + b"\0")
        with self.assertRaisesRegex(adapters.SourceError, "does not match the export manifest"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])
        self.assertFalse((self.work / "ingest" / "benign-lab.jsonl.gz").exists())

    def test_export_event_count_mismatch(self):
        meta_path = self.raw / "recordings" / "benign" / fixtures.RUNS[0] / "manifest.json"
        meta = json.loads(meta_path.read_text())
        meta["event_count"] += 1
        meta_path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(adapters.SourceError, "the export manifest says"):
            ingest.run(self.manifest(), self.raw, self.work, ["benign-lab"])

    def test_export_unknown_format_version(self):
        meta_path = self.raw / "recordings" / "benign" / fixtures.RUNS[0] / "manifest.json"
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
        lab = read(self.work / "extract" / "benign-lab.jsonl.gz")
        test = read(self.work / "extract" / "benign-lab-test.jsonl.gz")
        dest = {r["dedup_key"]: split.side(r["group"], 40) for r in lab}
        train_key = next(k for k, d in dest.items() if d == "train")
        kept = {r["dedup_key"] for r in read(self.work / "split" / "test.jsonl.gz")}
        i = next(i for i, r in enumerate(test) if r["dedup_key"] in kept)
        test[i]["dedup_key"] = train_key
        records.write_jsonl_gz(self.work / "extract" / "benign-lab-test.jsonl.gz", test)
        stage.write_stage(self.work, "extract", m, {}, json.loads((self.work / "extract" / "stage.json").read_text())["report"])
        rep = split.run(m, self.work, "public", 40)
        self.assertEqual(rep["splits"]["test"]["dropped_overlap"], before + 1)
        self.assertNotIn(train_key, {r["dedup_key"] for r in read(self.work / "split" / "test.jsonl.gz")})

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
        first = {p.name: p.read_bytes() for p in (self.work / "split").glob("*.jsonl.gz")}
        self.run_all(m)
        self.assertEqual(first, {p.name: p.read_bytes() for p in (self.work / "split").glob("*.jsonl.gz")})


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

    def test_verify_download(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "data.zip"
            f.write_bytes(b"dataset")
            digest = stage.sha256_file(f)
            self.assertEqual(adapters.verify_download({"name": "x", "sha256": None}, f), digest)
            self.assertEqual(adapters.verify_download({"name": "x", "sha256": digest}, f), digest)
            with self.assertRaisesRegex(adapters.SourceError, "does not match"):
                adapters.verify_download({"name": "x", "sha256": "0" * 64}, f)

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

    def test_stages_command_needs_no_module(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["stages"]), 0)
        for name in stage.STAGES:
            self.assertIn(name, out.getvalue())


if __name__ == "__main__":
    unittest.main()
