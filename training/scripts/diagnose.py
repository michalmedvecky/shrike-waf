#!/usr/bin/env python3
"""Diagnostics of finished models for model reports. Not a pipeline stage.

Usage (from training/, with the training virtual environment):

    python -I scripts/diagnose.py compare WORK MODEL_WORK [MODEL_WORK ...] [--at T ...]
    python -I scripts/diagnose.py fields WORK [--kind KIND]
    python -I scripts/diagnose.py ties WORK
    python -I scripts/diagnose.py matched OUT.json WORK [WORK ...]

- `compare` scores the test split of WORK with the exported int8 model
  (`export/model.onnx`) of each MODEL_WORK. For each model it prints the
  false positive rate per benign source and the detection per (tool,
  class), per class and overall, at the model's own medium block and
  detect thresholds and at every extra threshold given with --at. Two
  models compared on one WORK see the same requests (a like-for-like
  comparison across runs). The token tables are WORK's, so the models
  must share the normaliser and prefilter versions and the window and
  token settings (the module's hash may differ); the script refuses
  otherwise. It scores what `evaluate` scores as recorded requests: the
  benign test records and the attack records without `payload_fields`.
  Unflagged attack requests are left out, as in `evaluate`. Payload-list
  attack records are counted but not scored here, because `evaluate`
  scores them placed into a request. A request over the window budget
  counts as detected at the detect threshold (and every threshold at or
  below it), never as blocked, as in the engine.
- `fields` counts, for the benign test requests of WORK, the fields whose
  highest window reaches the medium block threshold, per field kind (and
  name for headers, cookies and query). With --kind it lists the values of
  that kind instead.
- `ties` reads `calibrate/scores.jsonl` and reports, for each threshold,
  how many benign calibration requests score exactly the value the
  threshold was placed above, and which fields of those requests reach it.

- `matched` gives the inputs of decision 0011 for runs of one test split:
  per WORK (a finished run: export and calibrate), detection of the
  recorded attack requests at exactly 3.10%, 3.38% and 1.00% benign FPR
  (a point is unmatched when the achieved FPR is under 80% of it) and
  their mean (the primary metric), on both evaluation bases (decision
  0016): `current` (recorded labels, xss set aside by issue #153) and
  `per_template` (`labels.evaluation_label`); per class at 3.10% and at
  the run's own medium block threshold; recon; and commix. As in the seed
  study of issue #151, a request's score leaves out its rows of a
  `Referer` or `Origin` that names a lab host (a property of the
  recording), and a request over the window budget is not counted as
  detected. The labels of the first WORK are used for all of them (one
  test split). Placed payload values are not in either basis. It writes
  OUT.json and prints a line per run.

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
import re
import sys

import numpy as np
import onnxruntime as ort

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from shrike_training import adapters, bundlecheck, data, labels, records  # noqa: E402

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
    opts = ort.SessionOptions()
    for key, value in bundlecheck.SESSION_CONFIG:  # the engine's session config
        opts.add_session_config_entry(key, value)
    sess = ort.InferenceSession(str(model_work / "export" / "model.onnx"), opts)
    name = sess.get_inputs()[0].name
    return np.concatenate([1.0 - sess.run(None, {name: table[i:i + 8192].astype(np.int64)})[0][:, data.BENIGN]
                           for i in range(0, len(table), 8192)])


def _load(work, split):
    path = work / "split" / f"{split}.jsonl.gz"
    return path, data.read_table(data.records_path_table(path), WIDTH)


def _tool(rec):
    """split.tool_of without importing split (which needs shrike_core); tests check they agree."""
    if not isinstance(adapters.ADAPTERS.get(rec["source"]), adapters.AttackLabExport):
        return None
    return rec["id"].split("/")[2]


def _unflagged(rec):
    """split.unflagged: an attack request none of whose fields the prefilter flagged (issue #110)."""
    return rec["label"] != "benign" and rec.get("payload_fields") is None and rec["windows"] == 0


def _request_score(rec, scores, max_windows=32):
    """(score, partial) as the engine computes them: float64, the first max_windows windows."""
    rows = data.engine_rows(rec["fields"], max_windows)
    partial = len(data.engine_rows(rec["fields"], 1 << 30)) > max_windows
    return (float(scores[rows].max()) if rows else 0.0), partial


def compare(work, model_works, extra):
    """Counts per (benign, source) and (tool, class) for each model: {model: {"points", "rows", "not_scored"}}."""
    path, table = _load(work, "test")
    result = {}
    for mw in model_works:
        if _versions(mw) != _versions(work):
            sys.exit(f"diagnose: the shrike_core versions or window settings of {mw} differ from {work}'s: "
                     "the token tables do not fit the model; compare runs of one normaliser and prefilter")
        th = _thresholds(mw)["medium"]
        points = [("block", th["block"]), ("detect", th["detect"])] + [(f"{t:g}", t) for t in extra]
        sc = _scores(mw, table)
        agg = collections.defaultdict(lambda: [0] * (1 + len(points)))
        not_scored = collections.Counter()
        for rec in records.read_jsonl_gz(path):
            if rec["label"] == "benign":
                key = ("benign", rec["source"])
            elif _unflagged(rec):
                not_scored["unflagged (left out, as in evaluate)"] += 1
                continue
            elif rec.get("payload_fields") is not None:
                not_scored["payload-list values (evaluate places them into requests)"] += 1
                continue
            else:
                label, reason = labels.evaluation_label(rec, _tool(rec))
                if reason:
                    not_scored[f"{reason} (set aside, as in evaluate; issue #157)"] += 1
                    continue
                key = (_tool(rec) or rec["source"], label)
            s, partial = _request_score(rec, sc)
            a = agg[key]
            a[0] += 1
            for i, (name, t) in enumerate(points):
                # Python floats: the comparison is in float64, as in the engine (a float32 one moves ties).
                a[1 + i] += s >= t or (partial and name != "block" and t <= th["detect"])
        result[mw] = {"points": points, "rows": dict(agg), "not_scored": dict(not_scored)}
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
        for what, n in sorted(not_scored.items()):
            print(f"  not scored: {n} {what}")
    return result


TARGETS = (0.0310, 0.0338, 0.0100)  # decision 0011's primary points
LAB_URL = re.compile(rb"^https?://[^/]*\.lab\.test(?:[:/?#]|$)", re.I)


def _lab_header(f):
    return (f["kind"] == "header" and records.get_bytes(f, "name").lower() in (b"referer", b"origin")
            and bool(LAB_URL.match(records.get_bytes(f, "decoded"))))


def _at(ben, target):
    """The threshold whose achieved benign FPR is the highest at or below target."""
    t = np.quantile(ben, 1 - target, method="higher")
    return np.nextafter(t, 1.0) if (ben >= t).mean() > target else t


def matched(out, works):
    """Decision 0011's inputs on both bases (see the module docstring); writes out and returns the result."""
    basis, result = None, {}
    for w in works:
        if result and _versions(w) != _versions(works[0]):
            sys.exit(f"diagnose: {w} has other shrike_core versions or window settings than {works[0]}")
        path, table = _load(w, "test")
        sc, th = _scores(w, table), _thresholds(w)["medium"]
        ben, rows, first = [], [], basis is None
        basis = {} if first else basis
        for rec in records.read_jsonl_gz(path):
            rs = data.engine_rows(rec["fields"], 32, with_fields=True)
            s = max((float(sc[r]) for r, f in rs if not _lab_header(f)), default=0.0)
            if rec["label"] == "benign":
                ben.append(s)
                continue
            if _unflagged(rec) or rec.get("payload_fields") is not None:
                continue
            if first:
                tool = _tool(rec)
                basis[rec["id"]] = (tool or rec["source"], rec["label"], labels.xss_set_aside(rec),
                                    *labels.evaluation_label(rec, tool))
            rows.append((rec["id"], s))
        ben = np.array(ben)
        ts = {t: _at(ben, t) for t in TARGETS}
        r = {"seed": _stage(w, "train")["report"].get("seed"), "block": float(th["block"]),
             "fpr_block": float((ben >= th["block"]).mean()),
             "fpr": {f"{t:.4f}": float((ben >= x).mean()) for t, x in ts.items()},
             "unmatched": [f"{t:.4f}" for t, x in ts.items() if (ben >= x).mean() < 0.8 * t]}
        for name in ("current", "per_template"):
            sel = collections.defaultdict(list)
            for i, s in rows:
                _tool_name, old, old_why, new, new_why = basis[i]
                lab, why = (old, old_why) if name == "current" else (new, new_why)
                if why == labels.RECON:
                    sel[labels.RECON].append(s)
                elif not why:
                    sel[lab].append(s)
                    sel["all"].append(s)
            pts = {f"{t:.4f}": float(np.mean(np.array(sel["all"]) >= x)) for t, x in ts.items()}
            r[name] = {"points": pts, "primary": float(np.mean(list(pts.values()))),
                       "class_310": {c: [len(v), float(np.mean(np.array(v) >= ts[0.0310]))] for c, v in sel.items()},
                       "class_own_block": {c: float(np.mean(np.array(v) >= th["block"])) for c, v in sel.items()}}
        com = np.array([s for i, s in rows if basis[i][0] == "commix" and basis[i][4] is None])
        r["commix"] = {"n": len(com), "at_310": float(np.mean(com >= ts[0.0310])) if len(com) else None,
                       "at_own_block": float(np.mean(com >= th["block"])) if len(com) else None}
        result[str(w)] = r
        print(f"{w.name} seed {r['seed']} unmatched {r['unmatched']} primary current "
              f"{100 * r['current']['primary']:.2f} per template {100 * r['per_template']['primary']:.2f}", flush=True)
    out.write_text(json.dumps(result, indent=1, sort_keys=True))
    return result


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
    tied_ids, out = {}, {}
    for sens, ths in sorted(rep["thresholds"].items()):
        for kind, t in sorted(ths.items()):
            below = values[values < t]
            v = float(below.max()) if below.size else None
            n = int((values == v).sum()) if v is not None else 0
            above = int((values >= t).sum())
            out[(sens, kind)] = {"threshold": t, "at_or_above": above, "tied_below": n, "tied_score": v}
            print(f"  {sens:6s} {kind:6s} {t:.17g}: {above} at or above; "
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
            best = max(((float(sc[f["windows"][0]:f["windows"][0] + f["windows"][1]].max()), i)
                        for i, f in enumerate(rec["fields"]) if f["windows"][1]), default=None)
            if best is None:
                c[("(no scored field)", "")] += 1
                continue
            f = rec["fields"][best[1]]
            c[(_field_key(f), _value(f))] += 1
        print(f"  the {len(ids)} requests at {v!r}, by the field holding their highest window:")
        for (k, val), n in c.most_common(5):
            print(f"    {n:6d}  {k}  {val!r}")
    return out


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
    m = sub.add_parser("matched")
    m.add_argument("out", type=pathlib.Path)
    m.add_argument("works", type=pathlib.Path, nargs="+")
    a = p.parse_args(argv)
    if a.command == "matched":
        matched(a.out, a.works)
    elif a.command == "compare":
        compare(a.work, a.models, a.at)
    elif a.command == "fields":
        fields(a.work, a.kind)
    else:
        ties(a.work)


if __name__ == "__main__":
    main()
