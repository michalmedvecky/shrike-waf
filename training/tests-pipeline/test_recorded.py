"""Tests of arm A in augment: recorded cmdi values of train placed in templates of benign train requests.

Run: scripts/check pipeline. The split files here are written by hand, so each rule of the leakage guard
(augment.blocked_routes, augment.templates, check_files' _recorded_provenance) is tested on a case made for it.
"""

import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import test_pipeline  # noqa: E402
from shrike_training import augment, extract, ingest, placement, records, split, windows  # noqa: E402
from shrike_training.stage import StageError  # noqa: E402


def rec(rid, label, fields, source=None):
    source = source or ("benign-lab" if label == "benign" else "attack-lab")
    out = {"id": rid, "source": source, "licence": "MIT", "label": label, "group": "g", "partial_parse": False,
           "dedup_key": rid, "payload_fields": None, "windows": len(fields), "fields": []}
    for kind, name, decoded in fields:
        f = records.put_bytes(records.put_bytes({"kind": kind}, "name", name), "decoded", decoded)
        f["windows"] = [0, 1]
        out["fields"].append(f)
    return out


def benign(rid, path, kind, name, value=b"x"):
    return rec(f"benign-lab/r/{rid}", "benign", [("path", b"", path), (kind, name, value)])


def commix(event, value, path=b"/cmd", name=b"cmd", extra=()):
    return rec(f"attack-lab/run1/commix/{event}", "cmdi",
               [("path", b"", path), ("query_name", b"", name), ("query", name, value), *extra])


class Work:
    def __init__(self, train, validation, test):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="shrike-armA-"))
        (self.dir / "split").mkdir()
        for name, recs in (("train", train), ("validation", validation), ("test", test)):
            records.write_jsonl_gz(self.dir / "split" / f"{name}.jsonl.gz", recs)


TRAIN = [benign("1", b"/search", "query", b"q"), benign("2", b"/login", "form", b"user"),
         benign("3", b"/notes", "json", b"title"), benign("4", b"/shop", "query", b"item"),
         benign("5", b"/feed", "query", b"tag"), benign("6", b"/bad path", "query", b"z"),
         benign("7", b"/profile", "form", b"bio"), benign("8", b"/api/items", "json", b"text"),
         benign("9", b"/about", "query", b"lang"),
         commix("a", b";id"), commix("b", b";id"), commix("c", b"|cat /etc/passwd"),
         commix("d", b";uname -a", extra=[("query_name", b"", b"x"), ("query", b"x", b";whoami")])]
VALIDATION = [rec("benign-lab/r/v1", "benign", [("path", b"", b"/notes"), ("json", b"doc.title", b"x")])]
TEST = [benign("t1", b"/search", "query", b"q"),
        rec("attack-lab-test/run2/commix/t2", "cmdi", [("path", b"", b"/shop"), ("query", b"other", b";ls")],
            source="attack-lab-test")]


class Templates(unittest.TestCase):
    def test_pairs_of_validation_and_test_never_become_templates(self):
        w = Work(TRAIN, VALIDATION, TEST)
        blocked = augment.blocked_routes(w.dir)
        self.assertIn((b"/search", b"q"), blocked)  # a test benign request's route and parameter
        self.assertIn((b"/notes", b"title"), blocked)  # a validation json key, by its last key
        self.assertIn((b"/shop", None), blocked)  # the path of a test attack
        tpl, dropped = augment.templates(w.dir, blocked)
        self.assertEqual(tpl, {"query": [(b"/about", b"lang"), (b"/feed", b"tag")], "form": [(b"/login", b"user"), (b"/profile", b"bio")],
                               "json": [(b"/api/items", b"text")]})
        self.assertEqual(dropped, {"query": 2, "form": 0, "json": 1})  # /bad path is not a template at all
        for kind, pairs in tpl.items():
            for t in pairs:
                self.assertFalse(t in blocked or (t[0], None) in blocked, (kind, t))

    def test_place_template_refuses_what_is_not_a_template(self):
        with self.assertRaises(ValueError):
            placement.place_template("query", b";id", b"/a b", b"q")
        with self.assertRaises(ValueError):
            placement.place_template("query", b";id", b"/a", b"q=1")
        with self.assertRaises(ValueError):
            placement.place_template("header", b";id", b"/a", b"q")


class Values(unittest.TestCase):
    def test_one_value_per_tool_and_folded_payload_with_one_payload_field(self):
        w = Work(TRAIN, VALIDATION, TEST)
        rep = {}
        got = augment.recorded_train_values(w.dir, rep)
        self.assertEqual(sorted(v for _r, v in got), [b";id", b"|cat /etc/passwd"])
        self.assertEqual(rep["values"], {"commix": 2})
        self.assertEqual(rep["requests"]["commix"], {"not one payload field": 1, "one payload field": 3})


class Variants(unittest.TestCase):
    def setUp(self):
        self.w = Work(TRAIN, VALIDATION, TEST)
        self.blocked = augment.blocked_routes(self.w.dir)
        tpl, _ = augment.templates(self.w.dir, self.blocked)
        self.allowed = {k: set(v) for k, v in tpl.items()}
        # As check_files builds it: unfiltered, with the hash of the source value.
        self.origins = {r["id"]: (r["source"], r["label"], r["group"], augment.payload_hash(v))
                        for r, v in augment.recorded_train_values(self.w.dir, {})}
        self.training = {t.name for t in augment.TRAINING} | {"plain"}
        self.table = windows.TokenTable(self.w.dir / "t.tokens.gz", None)
        self.addCleanup(self.table.close)

    def _variants(self, eval_payloads=frozenset()):
        rep = {}
        return list(augment._recorded_train_records(self.w.dir, rep, self.table, set(), set(), eval_payloads,
                                                    set())), rep

    def test_variants_use_templates_and_pass_the_check(self):
        out, rep = self._variants()
        self.assertGreater(len(out), 0)
        self.assertEqual(rep["values"], {"commix": 2})
        blocked, allowed, origins, training = self.blocked, self.allowed, self.origins, self.training
        placements = set()
        for v in out:
            a = v["augment"]
            placements.add(a["placement"])
            self.assertEqual(a["source"], augment.RECORDED_SOURCE)
            self.assertEqual(augment._recorded_provenance(v, origins, training, allowed, blocked, set(), "v"), [])
            f = v["fields"][v["payload_fields"][0]]
            self.assertEqual(f["kind"], a["placement"])
            if a["transform"] == "plain":
                self.assertIn(records.get_bytes(f, "decoded"), (b";id", b"|cat /etc/passwd"))
        self.assertEqual(placements, set(placement.TEMPLATE_KINDS))

    def test_check_fails_closed_on_every_kind_of_leak(self):
        out, _ = self._variants()
        blocked, allowed, origins, training = self.blocked, self.allowed, self.origins, self.training
        v = next(x for x in out if x["augment"]["placement"] == "query")

        def errors(rec, eval_payloads=frozenset(), templates=allowed):
            return augment._recorded_provenance(rec, origins, training, templates, blocked, eval_payloads, "v")

        # A template that is not a benign train pair.
        self.assertTrue(errors(v, templates={k: set() for k in allowed}))
        # The written request on a test route and parameter, whatever its template says.
        bad = {**v, "fields": [dict(f) for f in v["fields"]]}
        for f in bad["fields"]:
            if f["kind"] == "path":
                records.put_bytes(f, "decoded", b"/search")
            if f["kind"] == "query":
                records.put_bytes(f, "name", b"q")
        self.assertTrue(any("validation or test" in e for e in errors(bad)))
        # Its payload is a validation or test attack's.
        self.assertTrue(any("payload" in e for e in errors(v, {augment.payload_hash(augment.payload_of(v))})))
        # Made from a request that is not a recorded cmdi request of train.
        self.assertTrue(errors({**v, "augment": {**v["augment"], "of": "attack-lab/run1/commix/zzz"}}))
        # No template recorded at all.
        a = {k: x for k, x in v["augment"].items() if not k.startswith("template")}
        self.assertTrue(errors({**v, "augment": a}))

    def errors(self, rec, eval_payloads=frozenset()):
        return augment._recorded_provenance(rec, self.origins, self.training, self.allowed, self.blocked,
                                            eval_payloads, "v")

    def _query_variant(self):
        out, _ = self._variants()
        return next(x for x in out if x["augment"]["placement"] == "query" and x["augment"]["transform"] == "plain")

    def test_rule_c_request_must_match_its_template(self):
        v = self._query_variant()
        self.assertEqual(self.errors(v), [])
        a = dict(v["augment"])
        other = next(t for t in sorted(self.allowed["query"]) if t != (a["template_path"].encode(),
                                                                         a["template_name"].encode()))
        records.put_bytes(a, "template_path", other[0])
        records.put_bytes(a, "template_name", other[1])
        # Both pairs are allowed templates; only the request no longer matches the one it names.
        self.assertEqual(self.errors({**v, "augment": a}),
                         ["v: the request's path and name are not those of its template"])

    def test_rule_f_transform_must_be_a_training_transform(self):
        v = self._query_variant()
        bad = {**v, "augment": {**v["augment"], "transform": "fullwidth"}}
        self.assertIn("v: transform fullwidth is not in the training list", self.errors(bad))

    def test_id_must_match_provenance(self):
        v = self._query_variant()
        self.assertEqual(self.errors({**v, "id": v["id"] + "x"}), ["v: id does not match its provenance"])

    def test_source_label_and_group_must_be_the_originals(self):
        v = self._query_variant()
        for key, value in (("source", "benign-lab"), ("label", "sqli"), ("group", "other")):
            self.assertEqual(self.errors({**v, key: value}),
                             [f"v: source, label or group differ from those of {v['augment']['of']}"], key)

    def test_a_value_of_validation_or_test_gives_no_variant_at_all(self):
        # The test attack holds `|cat /etc/passwd`: a transform that changes its hash (whitespace) must not let it in.
        leak = rec("attack-lab-test/run2/commix/t3", "cmdi", [("path", b"", b"/x"), ("query", b"c", b"|cat /etc/passwd")],
                   source="attack-lab-test")
        self.w = Work(TRAIN, VALIDATION, TEST + [leak])
        _keys, eval_payloads = augment._split_sets(self.w.dir, ("validation", "test"))
        rep = {}
        out = list(augment._recorded_train_records(self.w.dir, rep, self.table, set(), set(), eval_payloads, set()))
        source = "attack-lab/run1/commix/c"
        self.assertEqual([v["id"] for v in out if v["augment"]["of"] == source], [])
        self.assertEqual(rep["dropped_values_payload_overlap"], {"commix": 1})
        self.assertEqual(rep["values"], {"commix": 1})
        # A hand-made whitespace variant of it fails the check, though its own payload hash is not blocked.
        src = next(r for r in TRAIN if r["id"] == source)
        ws = next(t for t in augment.TRAINING if t.name == "whitespace")
        v = augment.template_variant(src, b"|cat /etc/passwd", ws, "query", sorted(self.allowed["query"])[0], self.table)
        self.assertNotIn(augment.payload_hash(augment.payload_of(v)), eval_payloads)
        self.assertIn("v: the value it is made from occurs in a validation or test attack",
                      self.errors(v, eval_payloads))

    def test_a_payload_of_validation_or_test_is_dropped(self):
        out, _ = self._variants()
        # Every plain value blocked: no value is used, so no variant is made.
        plain = {augment.payload_hash(augment.payload_of(v)) for v in out if v["augment"]["transform"] == "plain"}
        again, rep = self._variants(eval_payloads=plain)
        self.assertEqual((again, rep["variants"], rep["dropped_values_payload_overlap"]), ([], 0, {"commix": 2}))
        # Only the transformed payloads blocked: those variants are dropped one by one, the plain ones stay.
        other = {augment.payload_hash(augment.payload_of(v)) for v in out} - plain
        again, rep = self._variants(eval_payloads=other)
        self.assertEqual({v["augment"]["transform"] for v in again}, {"plain"})
        self.assertEqual(rep["dropped_payload_overlap"], len(out) - len(again))

    def test_no_template_left_stops_the_stage(self):
        w = Work([r for r in TRAIN if r["fields"][1]["kind"] != "json"], VALIDATION, TEST)
        with self.assertRaisesRegex(StageError, "no template"):
            list(augment._recorded_train_records(w.dir, {}, self.table, set(), set(), set(), set()))


class EndToEnd(test_pipeline.Base):
    def test_a_bad_variant_leaves_no_stage_json(self):
        m = self.manifest()
        ingest.run(m, self.raw, self.work)
        extract.run(m, self.work)
        split.run(m, self.work, "public", 40)
        forged = {"id": "attack-lab/run1/commix/forged", "source": "attack-lab", "licence": "MIT", "label": "cmdi",
                  "group": "g"}

        def planted(work, rep, table, *_args):
            # Not made from a recorded cmdi request of train, on a template no benign train request has.
            yield augment.template_variant(forged, b";id", None, "query", (b"/forged", b"cmd"), table)

        original = augment._recorded_train_records
        augment._recorded_train_records = planted
        self.addCleanup(setattr, augment, "_recorded_train_records", original)
        with self.assertRaisesRegex(StageError, "augment/stage.json not written"):
            augment.run(m, self.work, recorded_cmdi=True)
        self.assertFalse((self.work / "augment" / "stage.json").exists())


if __name__ == "__main__":
    unittest.main()
