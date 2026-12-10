"""Stage `calibrate` (spec 10.2, 9.4): the six thresholds, through the real engine.

Builds a candidate bundle from `WORK/export/` (placeholder thresholds and
evaluation, a stub model card; C6-valid, never shipped), replays every
benign request of the validation split through the ML engine with it
(`replay`, crates/ml-replay), and fits each threshold to its spec 9.4
request-level false positive rate on those scores (`data.fit_thresholds`).

Only the benign half of validation is used: thresholds are set by false
positive rates. Test data is never read (spec 10.4).

Writes `WORK/calibrate/`: `candidate.swm` (which `evaluate` replays with
the fitted thresholds), `scores.jsonl` (one engine score per benign
validation request, for inspection) and `stage.json`, whose report holds
the thresholds, how each was reached, the resolution the data allows, and
a consistency check: the engine's request scores against the pipeline's
own (ONNX Runtime on the token tables, `data.request_scores`), which must
agree within the golden tolerance, or the training data and the engine
see different inputs.

Order: `calibrate` runs after `export`, because it replays the exported
(quantised) model; `make model` runs train, export, calibrate, evaluate,
bundle.
"""

import json

import numpy as np

from . import bundle, bundlecheck, data, records, replay
from .export import window_scores
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage

PLACEHOLDER_THRESHOLDS = {s: {"detect": 0.5, "block": 0.5} for s in ("low", "medium", "high")}
PLACEHOLDER_EVALUATION = {"benign_requests": 0, "attack_requests": 0, "false_positive_rate": 0.0,
                          "detection_rate": 0.0, "detection_rate_per_class": {}, "evasion_detection_rate": 0.0,
                          "evasion_requests": 0, "prefilter_cleared_attack_fields": 0.0,
                          "quantisation_detection_loss": 0.0, "previous": None, "gates_passed": False,
                          "candidate": True}
CANDIDATE_COMMIT = "0" * 40
CANDIDATE_CARD = ("# candidate 0.0.0\n\nA candidate bundle of the calibrate stage, built to replay requests "
                  "through the engine. Never shipped.\n")


def candidate(manifest, work):
    """The candidate bundle's bytes (C6-valid; thresholds and evaluation are placeholders)."""
    b, _m = bundle.build(manifest, work, "candidate", "0.0.0", PLACEHOLDER_THRESHOLDS, PLACEHOLDER_EVALUATION,
                         CANDIDATE_COMMIT, CANDIDATE_CARD)
    bundlecheck.check_bundle(b, golden=False)
    return b


def run(manifest, work, workers=None, log=print):
    sp = read_stage(work, "split", manifest)
    read_stage(work, "export", manifest)
    read_stage(work, "ingest", manifest)
    width = data.sequence_length(sp)
    out = fresh_dir(work, "calibrate")
    cand = out / "candidate.swm"
    cand.write_bytes(candidate(manifest, work))

    raw = replay.Raw(work)
    path = work / "split" / "validation.jsonl.gz"
    ids, reqs = [], []
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign" and rec.get("payload_fields") is None:
            ids.append(rec["id"])
            reqs.append(raw.request(rec))
    if not reqs:
        raise StageError("the validation split has no benign requests to calibrate on")
    log(f"calibrate: replaying {len(reqs)} benign validation requests through the engine")
    scored = replay.score(cand, reqs, workers)
    scores = np.array([s for s, _p, _r in scored], dtype=np.float64)
    partial = int(sum(p for _s, p, _r in scored))
    thresholds, how = data.fit_thresholds(scores)
    bundlecheck.check_order(thresholds)

    # The engine against the pipeline's own scores of the same requests.
    table, _labels, _rep, rq = data.load(path, width, requests=True)
    rows = window_scores((work / "export" / "model.onnx").read_bytes(), table)
    own, _partial = data.request_scores(rows, rq)
    own_by_id = dict(zip(rq.ids, own))
    diff = float(max(abs(own_by_id[i] - s) for i, s in zip(ids, scores)))
    if diff > bundlecheck.GOLDEN_TOLERANCE:
        raise StageError(f"the engine's request scores differ from the pipeline's by up to {diff:.4f}: "
                         "training data and engine do not see the same inputs")

    with open(out / "scores.jsonl", "w", encoding="utf-8") as f:
        for i, (s, p, r) in zip(ids, scored):
            f.write(json.dumps({"id": i, "score": s, "partial": p, "reason": r}, sort_keys=True) + "\n")
    n = len(scores)
    report = {
        "thresholds": thresholds,
        "how": how,
        "benign_requests": n,
        "resolution": 1.0 / n,
        "partial_requests": partial,
        "engine_vs_pipeline_max_difference": diff,
        "score_quantiles": {q: float(np.quantile(scores, float(q))) for q in ("0.5", "0.9", "0.99", "0.999")},
        "max_benign_score": float(scores.max()),
        "candidate_sha256": sha256_file(cand),
        "note": ("rates below the resolution (1 / benign requests) cannot be measured on this set: their "
                 "thresholds sit just above the highest benign score that the allowed count excludes"),
    }
    inputs = {s + "/stage.json": sha256_file(work / s / "stage.json") for s in ("split", "export", "ingest")}
    write_stage(work, "calibrate", manifest, inputs, report)
    return report
