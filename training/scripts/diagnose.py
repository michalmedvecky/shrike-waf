#!/usr/bin/env python3
"""Diagnostics of finished models for model reports. Not a pipeline stage.

Usage (from training/, with the training virtual environment):

    python -I scripts/diagnose.py compare WORK MODEL_WORK [MODEL_WORK ...] [--at T ...]
    python -I scripts/diagnose.py fields WORK [--kind KIND]
    python -I scripts/diagnose.py ties WORK

- `compare` scores the test split of WORK with the exported int8 model
  (`export/model.onnx`) of each MODEL_WORK. For each model it prints the
  false positive rate per benign source and the detection per (tool,
  class), per class and overall, at the model's own medium block and
  detect thresholds and at every extra threshold given with --at. Two
  models compared on one WORK see the same requests (a like-for-like
  comparison across runs). The token tables are WORK's, so the models
  must share the normaliser and prefilter versions; the script refuses
  otherwise.
- `fields` counts, for the benign test requests of WORK, the fields whose
  highest window reaches the medium block threshold, per field kind (and
  name for headers, cookies and query). With --kind it lists the values of
  that kind instead.
- `ties` reads `calibrate/scores.jsonl` and reports, for each threshold,
  how many benign calibration requests score exactly the value the
  threshold was placed above, and which fields of those requests reach it.

A request's score is the highest window score over the windows the engine
scores (`data.engine_rows`: the first 32 in field order), as in the
engine; ONNX Runtime on the token tables gives the engine's window scores
(calibrate checks this on every run). Everything is read-only: nothing is
written to WORK. The outputs are diagnostics on the test set and must not
be used to choose anything.
"""

import argparse
import collections
import json
import pathlib
import sys

import numpy as np
import onnxruntime as ort

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from shrike_training import data, records  # noqa: E402

WIDTH = 257


def _stage(work, name):
    return json.loads((work / name / "stage.json").read_text())


def _versions(work):
    """What the token tables depend on: the shrike_core versions and window and token settings, not its hash."""
    t = dict(_stage(work, "split")["report"]["shrike_core"])
    t.pop("module_sha256", None)
    return t


def _thresholds(work):
    return _stage(work, "calibrate")["report"]["thresholds"]


def _scores(model_work, table):
    sess = ort.InferenceSession(str(model_work / "export" / "model.onnx"))
    name = sess.get_inputs()[0].name
    return np.concatenate([1.0 - sess.run(None, {name: table[i:i + 8192].astype(np.int64)})[0][:, data.BENIGN]
                           for i in range(0, len(table), 8192)])


def _load(work, split):
    path = work / "split" / f"{split}.jsonl.gz"
    return path, data.read_table(data.records_path_table(path), WIDTH)


def _request_score(rec, scores):
    rows = data.engine_rows(rec["fields"], 32)
    return float(scores[rows].max()) if rows else 0.0


def compare(work, model_works, extra):
    path, table = _load(work, "test")
    for mw in model_works:
        if _versions(mw) != _versions(work):
            sys.exit(f"diagnose: the shrike_core versions or window settings of {mw} differ from {work}'s: "
                     "the token tables do not fit the model; compare runs of one normaliser and prefilter")
        th = _thresholds(mw)["medium"]
        points = [("block", th["block"]), ("detect", th["detect"])] + [(f"{t:g}", t) for t in extra]
        sc = _scores(mw, table)
        agg = collections.defaultdict(lambda: [0] * (1 + len(points)))
        for rec in records.read_jsonl_gz(path):
            s = _request_score(rec, sc)
            key = ("benign", rec["source"]) if rec["label"] == "benign" else (rec["id"].split("/")[2], rec["label"])
            a = agg[key]
            a[0] += 1
            for i, (_n, t) in enumerate(points):
                a[1 + i] += s >= t
        print(f"model {mw} on the test split of {work}")
        print("  thresholds: " + ", ".join(f"{n} {t:.6g}" for n, t in points))
        groups = collections.defaultdict(lambda: [0] * (1 + len(points)))
        for key, a in sorted(agg.items()):
            print(f"  {key[0]:12s} {key[1]:24s} {a[0]:6d} " + " ".join(f"{100 * x / a[0]:7.2f}%" for x in a[1:]))
            if key[0] == "benign":
                group = ["benign: all"]
            else:
                group = ["attack: all", f"class {key[1]}"] + (["attack: without nikto"] if key[0] != "nikto" else [])
            for g in group:
                groups[g] = [x + y for x, y in zip(groups[g], a)]
        for g, a in sorted(groups.items()):
            print(f"  {g:37s} {a[0]:6d} " + " ".join(f"{100 * x / a[0]:7.2f}% ({x})" for x in a[1:]))


def _field_key(f):
    if f["kind"] in ("header", "cookie", "query"):
        return f"{f['kind']} {records.get_bytes(f, 'name').decode('utf-8', 'replace')}"
    return f["kind"]


def _value(f):
    return records.get_bytes(f, "decoded").decode("utf-8", "replace")[:80]


def fields(work, kind):
    path, table = _load(work, "test")
    th = _thresholds(work)["medium"]["block"]
    sc = _scores(work, table)
    flagged, present, top = collections.Counter(), collections.Counter(), {}
    for rec in records.read_jsonl_gz(path):
        if rec["label"] != "benign":
            continue
        for f in rec["fields"]:
            start, count = f["windows"]
            if not count or (kind and f["kind"] != kind):
                continue
            key = _value(f) if kind else _field_key(f)
            m = float(sc[start:start + count].max())
            present[key] += 1
            flagged[key] += m >= th
            top[key] = max(top.get(key, 0.0), m)
    print(f"benign test fields of {work} at the medium block threshold {th:.6g}" + (f", kind {kind}" if kind else ""))
    for key in sorted(present, key=lambda k: (-flagged[k], -present[k]))[:20]:
        print(f"  {flagged[key]:6d} / {present[key]:6d}  max {top[key]:.3f}  {key}")


def ties(work):
    rep = _stage(work, "calibrate")["report"]
    scores = [json.loads(line) for line in (work / "calibrate" / "scores.jsonl").read_text().splitlines()]
    values = np.array([s["score"] for s in scores], dtype=np.float64)
    print(f"{len(values)} benign calibration requests of {work}")
    tied_ids = {}
    for sens, ths in sorted(rep["thresholds"].items()):
        for kind, t in sorted(ths.items()):
            below = values[values < t]
            v = float(below.max()) if below.size else None
            n = int((values == v).sum()) if v is not None else 0
            print(f"  {sens:6s} {kind:6s} {t:.17g}: {int((values >= t).sum())} at or above; "
                  f"{n} tied at the highest score below it ({v!r}), {t - v if v is not None else 0:.3g} below")
            if v is not None:
                tied_ids[v] = {s["id"] for s in scores if s["score"] == v}
    path, table = _load(work, "validation")
    sc = _scores(work, table)
    for v, ids in sorted(tied_ids.items()):
        c = collections.Counter()
        for rec in records.read_jsonl_gz(path):
            if rec["id"] not in ids:
                continue
            best = max((float(sc[f["windows"][0]:f["windows"][0] + f["windows"][1]].max()), i)
                       for i, f in enumerate(rec["fields"]) if f["windows"][1])
            f = rec["fields"][best[1]]
            c[(_field_key(f), _value(f))] += 1
        print(f"  the {len(ids)} requests at {v!r}, by the field holding their highest window:")
        for (k, val), n in c.most_common(5):
            print(f"    {n:6d}  {k}  {val!r}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("compare")
    c.add_argument("work", type=pathlib.Path)
    c.add_argument("models", type=pathlib.Path, nargs="+")
    c.add_argument("--at", type=float, action="append", default=[])
    f = sub.add_parser("fields")
    f.add_argument("work", type=pathlib.Path)
    f.add_argument("--kind")
    t = sub.add_parser("ties")
    t.add_argument("work", type=pathlib.Path)
    a = p.parse_args(argv)
    if a.command == "compare":
        compare(a.work, a.models, a.at)
    elif a.command == "fields":
        fields(a.work, a.kind)
    else:
        ties(a.work)


if __name__ == "__main__":
    main()
