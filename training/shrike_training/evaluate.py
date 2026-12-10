"""Stage `evaluate` (spec 10.2, 11.3): the evaluation report, through the real engine.

Replays the test set (spec 10.4) through the ML engine with the candidate
bundle of `calibrate` and its `medium` thresholds (`replay`), and writes
`WORK/evaluate/report.json`, `report.md` and `stage.json`. Its
`evaluation` object becomes the bundle manifest's (C6), and its gates,
gaps and weaknesses go into the model card.

What is measured, all at `medium` sensitivity:

- **benign test set**: test requests labelled benign (today Nextcloud,
  `benign-lab-test`): false positive rate at the block threshold, and at
  the detect threshold for information;
- **attack test set**: test attack requests as recorded, and test
  payload-list values placed into a request at a placement drawn from
  their id (`replay.placed_request`); detection at the block threshold,
  in all and per class, plus per placement;
- **evasion subset**: `augment/test-evasion`, rebuilt byte for byte and
  checked against its records; detection in all and per transform (issue
  #102 point 3);
- **attack values the prefilter clears** (issue #102 point 2): they have
  no windows and can never be scored, so they are counted on their own
  (the gate of at most 0.1% of attack fields) and left out of detection;
- **gates** of spec 11.3, each `pass`, `fail` or `not measured`. A gate
  without test data, or with a benign test set below the one million
  requests of spec 10.3, does not pass: `gates_passed` is true only when
  every gate passed on data of the size the spec requires.

For information only, never a gate: the same numbers on the validation
attacks and on validation attacks under the evasion transforms (the
"validation proxy"). Validation is held out from training by file, but
shares payload families with it, and its benign half set the thresholds,
so these numbers are optimistic; they are reported because the test set
holds no attacks yet (no attack lab recordings, issue #22).

The Core Rule Set comparison of spec 11.3 needs the ModSecurity engine
(M3) and is listed as not measured.
"""

import numpy as np

from . import data, records, replay
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .transforms import EVASION

MILLION = 1_000_000
GATES = {"fpr": 0.0002, "detection": 0.90, "per_class": 0.80, "per_class_min_samples": 500, "evasion": 0.70,
         "prefilter": 0.001, "regression": 0.01}


def _rate(hits, n):
    return float(hits) / n if n else None


class Set:
    """Requests of one evaluation set and what each one is."""

    def __init__(self, name):
        self.name, self.requests, self.label, self.group = name, [], [], []

    def add(self, req, label, group=None):
        self.requests.append(req)
        self.label.append(label)
        self.group.append(group)


def _attack_sets(raw, path, name, report):
    """(requests set, cleared count, attack fields) of the attack records of a split file."""
    s = Set(name)
    cleared = fields = 0
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign":
            continue
        if rec.get("payload_fields") is None:
            s.add(raw.request(rec), rec["label"], "recorded")
            fields += len(rec["fields"])
            cleared += sum(1 for f in rec["fields"] if f["windows"][1] == 0)
            continue
        fields += 1
        if rec["fields"][0]["windows"][1] == 0:
            cleared += 1
            continue
        placed = replay.placed_request(raw, rec)
        if placed is None:
            report["not_placeable"] = report.get("not_placeable", 0) + 1
            continue
        s.add(placed[0], rec["label"], placed[1])
    return s, cleared, fields


def _proxy_evasion(raw, path):
    s = Set("validation-proxy-evasion")
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign" or rec.get("payload_fields") != [0] or rec["fields"][0]["windows"][1] == 0:
            continue
        for t in EVASION:
            if not t.applies(rec["label"]):
                continue
            placed = replay.placed_request(raw, rec, t)
            if placed is not None:
                s.add(placed[0], rec["label"], t.name)
    return s


def _score(cand, s, workers, log):
    if s.requests:
        log(f"evaluate: replaying {len(s.requests)} requests of {s.name}")
    out = replay.score(cand, s.requests, workers)
    return np.array([x for x, _p, _r in out], dtype=np.float64), np.array([p for _x, p, _r in out], dtype=bool)


def _detection(s, scores, partial, t_block, t_detect):
    hit = scores >= t_block
    det = (scores >= t_detect) | partial
    labels, groups = np.array(s.label, dtype=object), np.array(s.group, dtype=object)
    per_class = {c: {"samples": int((labels == c).sum()), "rate": _rate(hit[labels == c].sum(), (labels == c).sum())}
                 for c in data.CLASSES[1:] if (labels == c).any()}
    per_group = {g: {"samples": int((groups == g).sum()), "rate": _rate(hit[groups == g].sum(), (groups == g).sum())}
                 for g in sorted(set(s.group)) if g is not None}
    return {"requests": len(s.requests), "detection_at_block": _rate(hit.sum(), len(hit)),
            "detection_at_detect": _rate(det.sum(), len(det)), "per_class": per_class, "per_group": per_group}


def run(manifest, work, workers=None, log=print):
    sp = read_stage(work, "split", manifest)
    aug = read_stage(work, "augment", manifest)
    ex = read_stage(work, "export", manifest)
    cal = read_stage(work, "calibrate", manifest)
    read_stage(work, "ingest", manifest)
    cand = work / "calibrate" / "candidate.swm"
    t = cal["report"]["thresholds"]["medium"]
    raw = replay.Raw(work)
    rep = {}

    # Benign test requests.
    benign = Set("benign-test")
    for rec in records.read_jsonl_gz(work / "split" / "test.jsonl.gz"):
        if rec["label"] == "benign":
            benign.add(raw.request(rec), "benign", rec["source"])
    bs, bp = _score(cand, benign, workers, log)
    n_benign = len(bs)
    fp_block = int((bs >= t["block"]).sum())
    fp_detect = int(((bs >= t["detect"]) | bp).sum())
    rep["benign"] = {"requests": n_benign, "false_positives_at_block": fp_block,
                     "false_positive_rate": _rate(fp_block, n_benign),
                     "false_positives_at_detect": fp_detect, "false_positive_rate_at_detect": _rate(fp_detect, n_benign),
                     "sources": sorted(set(benign.group)),
                     "resolution": 1.0 / n_benign if n_benign else None}

    # Attack test requests, and the prefilter count.
    attacks, cleared, attack_fields = _attack_sets(raw, work / "split" / "test.jsonl.gz", "attack-test", rep)
    s, p = _score(cand, attacks, workers, log)
    rep["attack"] = _detection(attacks, s, p, t["block"], t["detect"])
    rep["attack"]["fields"] = attack_fields
    rep["attack"]["fields_cleared_by_prefilter"] = cleared

    # Evasion subset, rebuilt from augment.
    evasion = Set("evasion")
    errors = []
    for rec in records.read_jsonl_gz(work / "augment" / "test-evasion.jsonl.gz"):
        req = replay.variant_request(raw, rec)
        errors += replay.check_variant(rec, req)
        evasion.add(req, rec["label"], rec["augment"]["transform"])
    if errors:
        raise StageError("evasion requests could not be rebuilt:\n" + "\n".join(errors[:20]))
    s, p = _score(cand, evasion, workers, log)
    rep["evasion"] = _detection(evasion, s, p, t["block"], t["detect"])

    # Validation proxy (information only).
    vpath = work / "split" / "validation.jsonl.gz"
    vattacks, vcleared, vfields = _attack_sets(raw, vpath, "validation-proxy", {})
    s, p = _score(cand, vattacks, workers, log)
    rep["validation_proxy"] = _detection(vattacks, s, p, t["block"], t["detect"])
    rep["validation_proxy"]["fields"], rep["validation_proxy"]["fields_cleared_by_prefilter"] = vfields, vcleared
    vev = _proxy_evasion(raw, vpath)
    s, p = _score(cand, vev, workers, log)
    rep["validation_proxy_evasion"] = _detection(vev, s, p, t["block"], t["detect"])

    quant = ex["report"]["quantisation"]["loss"]
    gates, gaps = _gates(rep, n_benign)
    passed = all(g["result"] == "pass" for g in gates)
    a = rep["attack"]
    evaluation = {
        "benign_requests": n_benign,
        "attack_requests": a["requests"],
        "false_positive_rate": rep["benign"]["false_positive_rate"] or 0.0,
        "detection_rate": a["detection_at_block"] or 0.0,
        "detection_rate_per_class": {c: {"samples": v["samples"], "rate": v["rate"]} for c, v in a["per_class"].items()},
        "evasion_detection_rate": rep["evasion"]["detection_at_block"] or 0.0,
        "evasion_requests": rep["evasion"]["requests"],
        "prefilter_cleared_attack_fields": _rate(cleared, attack_fields) or 0.0,
        "quantisation_detection_loss": quant,
        "previous": None,
        "gates_passed": passed,
        "gates_not_measured": [g["gate"] for g in gates if g["result"] == "not measured"],
        "validation_proxy": {
            "attack_requests": rep["validation_proxy"]["requests"],
            "detection_rate": rep["validation_proxy"]["detection_at_block"],
            "evasion_requests": rep["validation_proxy_evasion"]["requests"],
            "evasion_detection_rate": rep["validation_proxy_evasion"]["detection_at_block"],
        },
        "crs_comparison": None,
    }
    report = {"thresholds": t, "sets": rep, "gates": gates, "gaps": gaps,
              "weaknesses": _weaknesses(rep), "evaluation": evaluation,
              "line": sp["report"]["line"], "augment_seed": aug["report"]["seed"]}
    out = fresh_dir(work, "evaluate")
    (out / "report.json").write_text(data.dumps(report), encoding="utf-8")
    (out / "report.md").write_text(markdown(report), encoding="utf-8")
    inputs = {s + "/stage.json": sha256_file(work / s / "stage.json")
              for s in ("split", "augment", "export", "calibrate", "ingest")}
    write_stage(work, "evaluate", manifest, inputs, report)
    return report


def _fmt(x):
    return "n/a" if x is None else f"{100 * x:.2f}%"


def _gates(rep, n_benign):
    """Spec 11.3 gates: (gates, gap statements)."""
    gates, gaps = [], []

    def gate(name, threshold, value, ok, measured=True):
        gates.append({"gate": name, "threshold": threshold, "measured": _fmt(value) if measured else "no data",
                      "result": "not measured" if not measured else ("pass" if ok else "fail")})

    b, a, e = rep["benign"], rep["attack"], rep["evasion"]
    fpr_ok = b["false_positive_rate"] is not None and b["false_positive_rate"] <= GATES["fpr"]
    if n_benign < MILLION:
        gates.append({"gate": "False positive rate at block, benign test set", "threshold": "at most 0.02%",
                      "measured": f"{_fmt(b['false_positive_rate'])} on {n_benign:,} requests",
                      "result": "not measured"})
        gaps.append(f"The benign test set holds {n_benign:,} requests ({', '.join(b['sources']) or 'none'}), far "
                    f"below the 1,000,000 that spec 10.3 requires: a false positive rate of 0.02% cannot be "
                    f"measured on it (resolution 1 in {n_benign:,}), so the gate is not measured. "
                    f"{b['false_positives_at_block']} of its requests reach the block threshold"
                    + (" (it would pass at this size)." if fpr_ok else " (it fails even at this size)."))
    else:
        gate("False positive rate at block, benign test set", "at most 0.02%", b["false_positive_rate"], fpr_ok)
    has_attacks = a["requests"] > 0
    gate("Detection at block, all attack classes", "at least 90%", a["detection_at_block"],
         has_attacks and a["detection_at_block"] >= GATES["detection"], has_attacks)
    big = {c: v for c, v in a["per_class"].items() if v["samples"] >= GATES["per_class_min_samples"]}
    worst = min((v["rate"] for v in big.values()), default=None)
    gate("Detection per class with 500 or more samples", "at least 80% each", worst,
         bool(big) and worst >= GATES["per_class"], bool(big))
    gate("Detection on the evasion subset", "at least 70%", e["detection_at_block"],
         e["requests"] > 0 and e["detection_at_block"] >= GATES["evasion"], e["requests"] > 0)
    frac = _rate(a["fields_cleared_by_prefilter"], a["fields"])
    gate("Attack fields cleared by the prefilter", "at most 0.1%", frac,
         frac is not None and frac <= GATES["prefilter"], a["fields"] > 0)
    gates.append({"gate": "Regression against the previous released model", "threshold": "at most 1 pp worse",
                  "measured": "no previous release", "result": "pass"})
    if not has_attacks:
        gaps.append("The test set holds no attack requests: every attack source of the manifest in split test "
                    "is an attack lab recording (issue #22) or a dataset with an unclear licence, and none is "
                    "ingested yet, so detection, per-class detection and the prefilter gate are not measured. "
                    "The validation proxy below is the only detection estimate, and it is optimistic.")
    if e["requests"] == 0:
        gaps.append("The evasion subset is empty, because it is built from test attacks; the validation proxy "
                    "evasion set (the evasion transforms applied to validation attacks) stands in for it, for "
                    "information only.")
    gaps.append("The Core Rule Set comparison of spec 11.3 is not measured: it needs the ModSecurity engine (M3).")
    return gates, gaps


def _weaknesses(rep):
    out = []
    b = rep["benign"]
    if b["false_positive_rate"] is not None and b["false_positive_rate"] > GATES["fpr"]:
        out.append(f"False positives: {_fmt(b['false_positive_rate'])} of {b['requests']:,} held-out benign test "
                   f"requests ({', '.join(b['sources'])}) reach the medium block threshold, far above the 0.02% "
                   "target: the thresholds come from benign validation traffic of the training applications, "
                   "and traffic of an application the model has not seen scores higher.")
    for name in ("attack", "validation_proxy"):
        for c, v in sorted(rep[name]["per_class"].items()):
            if v["rate"] is not None and v["rate"] < 0.8:
                out.append(f"Class `{c}`: {_fmt(v['rate'])} detection at the medium block threshold on "
                           f"{v['samples']} {'test' if name == 'attack' else 'validation proxy'} requests.")
    for name in ("evasion", "validation_proxy_evasion"):
        for g, v in sorted(rep[name]["per_group"].items()):
            if v["rate"] is not None and v["rate"] < 0.7:
                out.append(f"Evasion transform `{g}`: {_fmt(v['rate'])} detection on {v['samples']} "
                           f"{'test' if name == 'evasion' else 'validation proxy'} requests.")
    for g, v in sorted(rep["validation_proxy"]["per_group"].items()):
        if v["rate"] is not None and v["rate"] < 0.8:
            out.append(f"Placement `{g}`: {_fmt(v['rate'])} detection on {v['samples']} validation proxy requests.")
    out.append("Trained without hard negatives (prose about SQL or shell, code in forum posts) and on benign "
               "traffic from seven lab applications only: false positives on other sites are likely higher than "
               "measured here.")
    return out


def markdown(r):
    t, s = r["thresholds"], r["sets"]
    lines = ["# Evaluation report", "", f"Medium thresholds: detect {t['detect']:.6f}, block {t['block']:.6f}.", "",
             "## Gates (spec 11.3)", "", "| Gate | Threshold | Measured | Result |", "| --- | --- | --- | --- |"]
    lines += [f"| {g['gate']} | {g['threshold']} | {g['measured']} | {g['result']} |" for g in r["gates"]]
    lines += ["", f"Gates passed: **{r['evaluation']['gates_passed']}**", "", "## Gaps", ""]
    lines += [f"- {g}" for g in r["gaps"]]
    b = s["benign"]
    lines += ["", "## Benign test set", "",
              f"{b['requests']:,} requests ({', '.join(b['sources'])}): {b['false_positives_at_block']} at or above "
              f"block ({_fmt(b['false_positive_rate'])}), {b['false_positives_at_detect']} at or above detect "
              f"({_fmt(b['false_positive_rate_at_detect'])})."]
    for name, title in (("attack", "Attack test set"), ("evasion", "Evasion subset"),
                        ("validation_proxy", "Validation proxy (information only)"),
                        ("validation_proxy_evasion", "Validation proxy evasion (information only)")):
        d = s[name]
        lines += ["", f"## {title}", "", f"{d['requests']:,} requests: {_fmt(d['detection_at_block'])} at block, "
                  f"{_fmt(d['detection_at_detect'])} at detect."]
        if d["per_class"]:
            lines += ["", "| Class | Requests | Detection at block |", "| --- | --- | --- |"]
            lines += [f"| {c} | {v['samples']} | {_fmt(v['rate'])} |" for c, v in d["per_class"].items()]
        if d["per_group"]:
            lines += ["", "| Placement or transform | Requests | Detection at block |", "| --- | --- | --- |"]
            lines += [f"| {g} | {v['samples']} | {_fmt(v['rate'])} |" for g, v in d["per_group"].items()]
    lines += ["", "## Known weaknesses", ""] + [f"- {w}" for w in r["weaknesses"]] + [""]
    return "\n".join(lines)
