"""Tests of bundle format 2, the field-aware input of arm N1 (dev-docs/ml/field-aware-input.md).

Run: scripts/check pipeline. Until shrike_core has the format 2 bindings,
format2_stub adds them for these tests only; format 1 is never touched.
The end-to-end class runs ingest to export in both formats on the
fixtures; calibrate and evaluate need an engine that loads format 2
bundles (team 1), so they are not run here.
"""

import base64
import contextlib
import io
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import fixtures  # noqa: E402
import format2_stub  # noqa: E402
import shrike_core  # noqa: E402
from shrike_training import bundlecheck, cli, names, records, renaming, windows  # noqa: E402
from shrike_training.stage import StageError  # noqa: E402

PATCH = format2_stub.Patch()


def setUpModule():
    PATCH.apply()


def tearDownModule():
    PATCH.undo()


def _req(target, body=b"", ctype=None, method=b"POST", extra=()):
    headers = [(b"Host", b"app.test")] + list(extra)
    if ctype:
        headers += [(b"Content-Type", ctype), (b"Content-Length", str(len(body)).encode())]
    return method, target, headers, body, "complete" if body else "none"


def _fields(parts):
    return shrike_core.normalise(*parts)[0]


def _index(parts, kind, name):
    return next(i for i, f in enumerate(_fields(parts)) if f[0] == kind and f[1] == name)


class Names(unittest.TestCase):
    def test_pool_is_the_most_frequent_benign_names_ties_by_bytes(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)

        def rec(label, *fields):
            return {"label": label, "fields": [records.put_bytes({"kind": k}, "name", n) for k, n in fields]}

        recs = [rec("benign", ("query", b"b"), ("query", b"a"), ("form", b"x")),
                rec("benign", ("query", b"b"), ("query", b"c")),
                rec("sqli", ("query", b"z"), ("query", b"z"), ("query", b"z")),
                rec("benign", ("path", b""), ("header", b"Accept"))]
        records.write_jsonl_gz(tmp / "train.jsonl.gz", recs)
        pool = names.build(tmp / "train.jsonl.gz", size=2)
        self.assertEqual(pool["query"], [b"b", b"a"])  # b twice; a before c on a tie; z is an attack's
        self.assertEqual(pool["form"], [b"x"])
        self.assertEqual(pool["header"], [b"Accept"])
        self.assertEqual(names.loads(names.dumps(pool)), pool)

    def test_draw_is_deterministic_and_only_for_bare_records(self):
        pool = {k: [] for k in names.NAMED_KINDS} | {"query": [b"one", b"two", b"three"]}
        self.assertEqual(names.draw("r1", "query", pool), names.draw("r1", "query", pool))
        self.assertEqual({names.draw(f"r{i}", "query", pool) for i in range(50)}, {b"one", b"two", b"three"})
        self.assertEqual(names.draw("r1", "form", pool), b"")
        bare = {"id": "r1", "payload_fields": [0]}
        self.assertIsNotNone(names.bare_name(bare, [("query", b"", b"v")], pool))
        self.assertIsNone(names.bare_name(bare, [("query", b"q", b"v")], pool))  # placed: has a name
        self.assertIsNone(names.bare_name(bare | {"augment": {}}, [("query", b"", b"v")], pool))
        self.assertIsNone(names.bare_name({"id": "r1", "payload_fields": None}, [("query", b"", b"v")], pool))
        self.assertIsNone(names.bare_name(bare, [("path", b"", b"/x")], pool))  # path has no slot


class Tables(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.p = shrike_core.PREFILTER_VERSION

    def _table(self, fmt=2, pool=None):
        return windows.TokenTable(self.tmp / f"t{fmt}{pool is not None}.tokens.gz", self.p, fmt, pool)

    def test_format_2_rows_are_class_slot_separator_value(self):
        with self._table() as t:
            entries, total = t.fields([("query", b"cmd", b"a; cat /etc/passwd")])
        table = windows.read_table(t.path, 290)
        row = windows.rows(table, entries[0]["windows"], 290)[0]
        f1 = shrike_core.tokens("query", b"a; cat /etc/passwd", self.p)[0]
        self.assertEqual(len(row), 290)
        self.assertEqual(row[0], f1[0])
        self.assertEqual(row[1:33], [272] * 29 + list(b"cmd"))
        self.assertEqual(row[33], 273)
        self.assertEqual(row[34:], f1[1:])
        self.assertEqual((records.get_bytes(entries[0], "name"), total), (b"cmd", 1))

    def test_rows_are_shared_per_kind_slot_and_value(self):
        v = b"x' OR 1=1--"
        long_a, long_b = b"a" * 8 + b"z" * 32, b"b" * 8 + b"z" * 32  # the same last 32 bytes
        with self._table() as t:
            refs = [t.add("query", v, n)[0] for n in (b"id", b"page", b"id", long_a, long_b)]
            h = [t.add("header", v, n)[0] for n in (b"X-Api", b"x-api")]
        self.assertEqual(refs[0], refs[2])
        self.assertNotEqual(refs[0], refs[1])
        self.assertEqual(refs[3], refs[4])
        self.assertEqual(h[0], h[1])  # header names are lowercased in the slot

    def test_bare_records_get_a_drawn_name_only_with_a_pool(self):
        pool = {k: [] for k in names.NAMED_KINDS} | {"query": [b"search_term"]}
        rec = {"id": "list/1", "payload_fields": [0]}
        fields = [("query", b"", b"<script>alert(1)</script>")]
        with self._table(pool=pool) as t:
            e, _n = t.fields(fields, rec)
        with self._table() as u:
            f, _n = u.fields(fields, rec)
        row = windows.rows(windows.read_table(t.path, 290), e[0]["windows"], 290)[0]
        self.assertEqual(bytes(x for x in row[1:33] if x != 272), b"search_term")
        row = windows.rows(windows.read_table(u.path, 290), f[0]["windows"], 290)[0]
        self.assertEqual(row[1:33], [272] * 32)
        self.assertEqual(records.get_bytes(e[0], "name"), b"")  # the record keeps its own (empty) name
        self.assertEqual(t.stats["named_bare_records"], 1)

    def test_format_1_is_unchanged(self):
        self.assertNotIn("bundle_format", windows.versions(self.p))
        self.assertEqual(windows.versions(self.p, 2)["bundle_format"], 2)
        self.assertEqual(windows.versions(self.p, 2)["tokens"]["sequence_length"], 290)
        with self.assertRaises(ValueError):
            windows.TokenTable(self.tmp / "x.tokens.gz", self.p, 1, {})
        with windows.TokenTable(self.tmp / "f1.tokens.gz", self.p) as t:
            e, _n = t.fields([("query", b"cmd", b"a; id")])
        self.assertEqual(windows.rows(windows.read_table(t.path), e[0]["windows"]),
                         shrike_core.tokens("query", b"a; id", self.p))


class Renaming(unittest.TestCase):
    core = format2_stub.FakeCore

    def _rename(self, parts, targets, cands=None, rid="r"):
        return renaming.rename(parts, targets, cands or (lambda k: renaming.NEUTRAL[k]), rid, self.core)

    def test_query_key_replaced_in_place_with_the_first_free_candidate(self):
        parts = _req(b"/a?q=1&cmd=;id&z=2", method=b"GET")
        i = _index(parts, "query", b"cmd")
        new, done = self._rename(parts, [i])
        want = renaming.order("r", i, renaming.NEUTRAL["query"])[0]
        self.assertEqual(new[1], b"/a?q=1&" + want + b"=;id&z=2")
        self.assertEqual(done, [(i, b"cmd", want)])

    def test_only_the_target_occurrence_of_a_repeated_key(self):
        parts = _req(b"/a?cmd=x&cmd=;id", method=b"GET")
        i = [n for n, f in enumerate(_fields(parts)) if f[0] == "query" and f[3] == b";id"][0]
        new, _done = self._rename(parts, [i])
        self.assertTrue(new[1].startswith(b"/a?cmd=x&"))
        self.assertFalse(new[1].endswith(b"&cmd=;id"))

    def test_a_name_the_request_has_is_skipped_and_fields_get_their_own_names(self):
        first = renaming.order("r", 0, [b"aa", b"bb", b"cc"])
        parts = _req(b"/a?" + first[0] + b"=1&x=;id&y=$(id)", method=b"GET")
        ix, iy = _index(parts, "query", b"x"), _index(parts, "query", b"y")
        _new, done = self._rename(parts, [ix, iy], lambda k: [b"aa", b"bb", b"cc"])
        got = [n for _i, _o, n in done]
        self.assertNotIn(first[0], got)
        self.assertEqual(len(set(got)), 2)

    def test_form_json_and_multipart_keys_and_content_length(self):
        body = b"user=alice&cmd=%3Bid"
        parts = _req(b"/f", body, b"application/x-www-form-urlencoded")
        new, _d = self._rename(parts, [_index(parts, "form", b"cmd")])
        self.assertNotIn(b"cmd=", new[3])
        self.assertIn((b"Content-Length", str(len(new[3])).encode()), new[2])
        self.assertTrue(new[3].endswith(b"=%3Bid"))

        body = b'{"a":{"b":["x",";id"]},"c\\u002ed":"$(id)"}'
        parts = _req(b"/j", body, b"application/json")
        fields = _fields(parts)
        i = next(n for n, f in enumerate(fields) if f[0] == "json" and f[3] == b";id")
        new, done = self._rename(parts, [i])
        self.assertEqual(done[0][1], b"b")  # the key whose array holds the string
        self.assertTrue(new[3].startswith(b'{"a":{"' + done[0][2] + b'":["x",";id"]}'))

        body = (b'--B\r\nContent-Disposition: form-data; name="cmd"\r\n\r\n;id\r\n--B--\r\n')
        parts = _req(b"/m", body, b"multipart/form-data; boundary=B")
        new, done = self._rename(parts, [_index(parts, "multipart", b"cmd")])
        self.assertIn(b'name="' + done[0][2] + b'"', new[3])

    def test_no_name_field_and_transfer_encoding_are_skipped(self):
        parts = _req(b"/j", b'["x", ";id"]', b"application/json")
        i = next(n for n, f in enumerate(_fields(parts)) if f[0] == "json" and f[3] == b";id")
        with self.assertRaisesRegex(renaming.Skip, "no name field"):
            self._rename(parts, [i])
        parts = _req(b"/f", b"cmd=%3Bid", b"application/x-www-form-urlencoded",
                     extra=[(b"Transfer-Encoding", b"chunked")])
        with self.assertRaisesRegex(renaming.Skip, "transfer-encoding"):
            self._rename(parts, [_index(parts, "form", b"cmd")])

    def test_renamed_request_normalises_with_the_new_name_and_the_same_value(self):
        parts = _req(b"/a?cmd=;id", method=b"GET")
        i = _index(parts, "query", b"cmd")
        new, done = self._rename(parts, [i])
        f = _fields(new)
        self.assertEqual((f[i][0], f[i][1], f[i][3]), ("query", done[0][2], b";id"))

    def test_pools_follow_the_note(self):
        for kind, pool in renaming.NEUTRAL.items():
            self.assertEqual(len(pool), 20 if kind != "multipart" else 8)
            self.assertTrue(all(renaming.PLAIN.fullmatch(n) for n in pool))
            self.assertFalse(set(pool) & set(renaming.PROBE_1_NAMES))
        self.assertEqual(len(renaming.PROBE_1_NAMES), 12)
        self.assertTrue(all(renaming.PROBE_1_PLAIN.fullmatch(n) for n in renaming.PROBE_1_NAMES))


class Vectors(unittest.TestCase):
    def _file(self, **kw):
        import json

        lines = [json.dumps({"id": f"v{i}", "kind": "query", "label": "benign", "value_base64": "eA==",
                             "windows": [[1.0] + [0.0] * 7]} | kw) for i in range(200)]
        return ("\n".join(lines) + "\n").encode()

    def test_name_base64_is_required_in_format_2_and_unknown_in_format_1(self):
        self.assertEqual(len(bundlecheck.parse_vectors(self._file())), 200)
        with self.assertRaisesRegex(bundlecheck.BundleError, "name_base64"):
            bundlecheck.parse_vectors(self._file(), fmt=2)
        v = bundlecheck.parse_vectors(self._file(name_base64="Y21k"), fmt=2)
        self.assertEqual(v[0]["name"], b"cmd")
        with self.assertRaisesRegex(bundlecheck.BundleError, "unknown key"):
            bundlecheck.parse_vectors(self._file(name_base64="Y21k"))
        with self.assertRaisesRegex(bundlecheck.BundleError, "at most 1024"):
            bundlecheck.parse_vectors(self._file(name_base64=base64.b64encode(b"n" * 1025).decode()), fmt=2)

    def test_engine_formats_and_layout(self):
        self.assertIn(2, bundlecheck.SUPPORTED_FORMATS)
        t = bundlecheck.token_layout(2, bundlecheck.engine_constants()[3])
        self.assertEqual((t["sequence"], t["vocabulary"], t["separator"], t["name_slot"]), (290, 274, 273, 32))


class Manifests(unittest.TestCase):
    """Checks 5 to 10 of a format 2 manifest, with format 2 in the module (the stub until team 1's bindings)."""

    def _manifest(self, **tokens):
        import json

        data = (HERE.parent.parent / "testdata" / "model-bundle" / "valid" / "tiny.swm").read_bytes()
        m = json.loads(bundlecheck.read_tar(data)["manifest.json"])
        m["format"] = 2
        m["tokens"].update(vocabulary=274, sequence=290, separator=273, name_slot=32)
        for k, v in tokens.items():
            if v is None:
                del m["tokens"][k]
            else:
                m["tokens"][k] = v
        return json.dumps(m).encode()

    def test_format_2_layout_passes_and_a_wrong_one_fails(self):
        self.assertEqual(bundlecheck.check_manifest(self._manifest())["format"], 2)
        with self.assertRaisesRegex(bundlecheck.BundleError, "bundle.tokens"):
            bundlecheck.check_manifest(self._manifest(sequence=257))
        with self.assertRaisesRegex(bundlecheck.BundleError, "bundle.manifest.*separator"):
            bundlecheck.check_manifest(self._manifest(separator=None))


class EndToEnd(unittest.TestCase):
    """Ingest to export in format 1 and in format 2 on the fixtures (train on CPU, two epochs)."""

    @classmethod
    def setUpClass(cls):
        try:
            import onnxruntime  # noqa: F401
            import torch  # noqa: F401
        except ImportError as e:
            raise unittest.SkipTest(f"needs training/requirements.lock: {e}") from None
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="shrike-format2-"))
        raw = cls.tmp / "raw"
        pin = fixtures.build_raw(raw)
        cls.manifest = fixtures.manifest(cls.tmp / "manifest.yaml", pin)
        cls.w1, cls.w2 = cls.tmp / "w1", cls.tmp / "w2"
        cls.pool = cls.tmp / "pool.json"
        out = io.StringIO()

        def run(*args):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = cli.main([args[0], "--manifest", str(cls.manifest), *args[1:]])
            assert code == 0, f"{args} failed:\n{out.getvalue()[-3000:]}"

        run("run", "--work", str(cls.w1), "--raw", str(raw))
        run("name-pool", "--work", str(cls.w1), "--out", str(cls.pool))
        run("run", "--work", str(cls.w2), "--raw", str(raw), "--bundle-format", "2", "--name-pool", str(cls.pool))
        run("train", "--work", str(cls.w2), "--epochs", "2", "--device", "cpu")
        run("export", "--work", str(cls.w2))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @staticmethod
    def _without_windows(path):
        out = []
        for r in records.read_jsonl_gz(path):
            for f in r["fields"]:
                f["windows"] = f["windows"][1]  # the count stays; the row reference differs by construction
            out.append(r)
        return out

    def test_identity_check_of_the_note(self):
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import n1_probes

        self.assertEqual(n1_probes.identity(self.w1, self.w2), [])
        self.assertEqual(n1_probes.identity(self.w1, self.w1), [])

    def test_records_are_the_same_in_both_formats_apart_from_row_references(self):
        for rel in ("split/train", "split/validation", "split/test", "augment/train", "augment/test-evasion"):
            self.assertEqual(self._without_windows(self.w1 / f"{rel}.jsonl.gz"),
                             self._without_windows(self.w2 / f"{rel}.jsonl.gz"), rel)
        self.assertEqual((self.w1 / "augment" / "body-probes.jsonl.gz").read_bytes(),
                         (self.w2 / "augment" / "body-probes.jsonl.gz").read_bytes())

    def test_tables_are_format_2_and_checked(self):
        import json

        sp = json.loads((self.w2 / "split" / "stage.json").read_text())
        self.assertEqual(sp["report"]["shrike_core"]["bundle_format"], 2)
        self.assertEqual(data_width := sp["report"]["shrike_core"]["tokens"]["sequence_length"], 290)
        for rel in ("split/train", "split/test", "augment/train"):
            self.assertEqual(windows.check_file(self.w2 / f"{rel}.jsonl.gz", width=data_width), [], rel)
        self.assertNotIn("bundle_format", json.loads((self.w1 / "split" / "stage.json").read_text())
                         ["report"]["shrike_core"])

    def test_model_and_vectors_are_format_2(self):
        import json

        ex = json.loads((self.w2 / "export" / "stage.json").read_text())
        self.assertEqual(ex["report"]["bundle_format"], 2)
        # 131,976 in PyTorch (the note's count); folding batch normalisation removes its 2,048 parameters.
        self.assertEqual(ex["report"]["parameters"], 131_976 - 2_048)
        self.assertTrue(ex["report"]["golden_check"]["passed"])
        vectors = [json.loads(line) for line in (self.w2 / "export" / "vectors.jsonl").read_text().splitlines()]
        self.assertTrue(all("name_base64" in v for v in vectors))
        ids = {v["id"] for v in vectors}
        self.assertTrue({"name-long", "name-header-case", "name-json-path", "name-not-utf8", "name-title",
                         "name-cmd"} <= ids)
        by = {v["id"]: v for v in vectors}
        self.assertNotEqual(by["name-title"]["windows"], by["name-cmd"]["windows"])
        for v in vectors:
            if v["kind"] in ("path", "body_raw"):
                self.assertEqual(v["name_base64"], "")

    def test_ensemble_in_format_2(self):
        import json

        sys.path.insert(0, str(HERE.parent / "scripts"))
        import stability

        out = self.tmp / "ens"
        with contextlib.redirect_stdout(io.StringIO()):
            stability.main(["--manifest", str(self.manifest), "ensemble", str(out), str(self.w2), str(self.w2)])
        ex = json.loads((out / "export" / "stage.json").read_text())
        self.assertEqual(ex["report"]["bundle_format"], 2)
        self.assertTrue(ex["report"]["golden_check"]["passed"])
        self.assertEqual(ex["report"]["parameters"], 2 * (131_976 - 2_048))

    def test_probe_sets_rename_only_the_target_names(self):
        sys.path.insert(0, str(HERE.parent / "scripts"))
        import n1_probes

        out = self.tmp / "probes"
        out.mkdir()
        rep = n1_probes.build(self.w1, out, format2_stub.FakeCore)
        self.assertGreater(rep["probe_1"]["requests"], 0)
        for name in ("probe-1.jsonl.gz", "probe-2.jsonl.gz"):
            lines = list(records.read_jsonl_gz(out / name))
            self.assertEqual(len(lines) % 2, 0)
            for orig, new in zip(lines[::2], lines[1::2]):
                self.assertEqual((orig["variant"], new["variant"], orig["id"]), ("original", "renamed", new["id"]))
                a = shrike_core.normalise(*records.request_parts(orig))[0]
                b = shrike_core.normalise(*records.request_parts(new))[0]
                self.assertEqual([(f[0], f[3]) for f in a if not f[0].endswith("_name")],
                                 [(f[0], f[3]) for f in b if not f[0].endswith("_name")])
                changed = {i for i, (x, y) in enumerate(zip(a, b)) if x[1] != y[1]}
                targets = {i for i, _o, _n in orig["renamed"]}
                self.assertTrue(targets <= changed)
                for i, _old, new_name in orig["renamed"]:
                    self.assertEqual(b[i][1].split(b".")[-1], base64.b64decode(new_name))

    def test_a_pool_from_other_data_is_refused(self):
        bad = self.tmp / "bad-pool.json"
        pool = names.read(self.pool)
        pool["query"] = [b"not_from_this_train"]
        names.write(bad, pool)
        w3 = self.tmp / "w3"
        shutil.copytree(self.w2 / "ingest", w3 / "ingest")
        from shrike_training import extract, split
        from shrike_training.manifest import Manifest

        m = Manifest(self.manifest)
        extract.run(m, w3, None, 2, bad)
        with self.assertRaisesRegex(StageError, "name pool"):
            split.run(m, w3)

    def test_name_substitution_changes_only_attack_names_in_the_train_table(self):
        # Arm N1b (issue #253): with p = 1, every named field of an attack record gets a benign name of its kind in
        # the train table; records, benign rows and every other file stay as in N1.
        import json

        from shrike_training import augment
        from shrike_training.manifest import Manifest

        m = Manifest(self.manifest)
        w5 = self.tmp / "w5"
        for st in ("ingest", "extract", "split"):
            shutil.copytree(self.w2 / st, w5 / st)
        rep = augment.run(m, w5, 1.0)
        self.assertEqual(rep["name_substitution"]["p"], 1.0)
        self.assertGreater(rep["train"]["windows"]["substituted_names"], 0)
        for rel in ("test-evasion.jsonl.gz", "test-evasion.tokens.gz", "body-probes.jsonl.gz"):
            self.assertEqual((w5 / "augment" / rel).read_bytes(), (self.w2 / "augment" / rel).read_bytes(), rel)
        self.assertEqual(self._without_windows(w5 / "augment/train.jsonl.gz"),
                         self._without_windows(self.w2 / "augment/train.jsonl.gz"))
        sp = json.loads((self.w2 / "split" / "stage.json").read_text())
        prefilter, width = windows.recorded_prefilter_version(sp), 290
        counts = names.benign_counts(w5 / "split" / "train.jsonl.gz")
        benign = {k: set(v[0]) for k, v in counts.items()}
        table = windows.read_table(w5 / "augment" / "train.tokens.gz", width)
        checked = {"attack": 0, "benign": 0}
        for rec in records.read_jsonl_gz(w5 / "augment" / "train.jsonl.gz"):
            fields = windows.fields_of_record(rec)
            for i, f in enumerate(rec["fields"]):
                if not f["windows"][1]:
                    continue
                kind, name, decoded = fields[i]
                if rec["label"] != "benign" and kind in names.NAMED_KINDS:
                    slot = names.substituted(rec, i, kind, counts, 1.0)
                    self.assertIn(slot, benign[kind] | {b""})
                    checked["attack"] += 1
                elif rec["label"] == "benign" and kind in names.NAMED_KINDS and not names.is_bare(rec, fields):
                    slot = name
                    checked["benign"] += 1
                else:
                    continue
                want = shrike_core.tokens(kind, decoded, prefilter, name=slot, format=2)
                self.assertEqual(windows.rows(table, f["windows"], width), want)
        self.assertGreater(min(checked.values()), 0)
        # Deterministic, and p decides per field.
        self.assertEqual(names.substituted({"id": "a", "label": "sqli"}, 0, "query", counts, 1.0),
                         names.substituted({"id": "a", "label": "sqli"}, 0, "query", counts, 1.0))
        self.assertIsNone(names.substituted({"id": "a", "label": "benign"}, 0, "query", counts, 1.0))
        self.assertIsNone(names.substituted({"id": "a", "label": "sqli"}, 0, "path", counts, 1.0))
        some = [names.substituted({"id": f"r{j}", "label": "sqli"}, 0, "query", counts, 0.5) for j in range(400)]
        self.assertTrue(150 < sum(x is None for x in some) < 250)
        with self.assertRaisesRegex(StageError, "format 2"):
            augment.run(m, self.w1, 1.0)

    def test_weighted_draw_follows_the_counts(self):
        counts = {"query": ([b"a", b"b"], [3, 4])}
        got = [names.weighted_draw(f"k{j}", "query", counts) for j in range(4000)]
        self.assertAlmostEqual(got.count(b"a") / len(got), 0.75, delta=0.03)
        self.assertEqual(names.weighted_draw("x", "form", counts), b"")

    def test_format_2_needs_a_pool_and_format_1_refuses_one(self):
        from shrike_training import extract
        from shrike_training.manifest import Manifest

        m = Manifest(self.manifest)
        with self.assertRaisesRegex(StageError, "name pool"):
            extract.run(m, self.tmp / "w4", None, 2, None)
        with self.assertRaisesRegex(StageError, "name pool"):
            extract.run(m, self.tmp / "w4", None, 1, self.pool)


if __name__ == "__main__":
    unittest.main()
