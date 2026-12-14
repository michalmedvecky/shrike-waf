"""Stage `calibrate` (spec 10.2, 9.4): the six thresholds, through the real engine.

Builds a candidate bundle from `WORK/export/` (placeholder thresholds and
evaluation, a stub model card; C6-valid, never shipped), replays every
benign request of the validation split through the ML engine with it
(`replay`, crates/ml-replay), and fits each threshold to its spec 9.4
request-level false positive rate on those scores (`data.fit_thresholds`).
A request over the window budget is a false positive at every detect
threshold and never one at a block threshold, as in the engine. The stage
fails when a threshold cannot reach its rate (more such requests, or more
scores of 1, than the rate allows), rather than write a threshold of 1.

Ties and drift (issue #124): many benign requests can share one score (all
of 0.3.0's 622 requests whose top window was the path `/`), and another
architecture or ONNX Runtime build scores them a little differently. A
threshold placed one rounding step above such a tie would let a drift
carry the whole tie across it. So each threshold is placed more than
`data.TIE_MARGIN` above the benign score it was fitted above
(`data.with_margin`): a raise of at most the margin, which can only lower
its false positive count, and after which a drift of up to the margin
adds none. The margin is a policy tied to the bundle check (the
golden-vector tolerance of C6), not a measured bound (`data.TIE_MARGIN`).
A threshold that the margin would take above 1 is capped at 1.0 with a
smaller margin (`margin_reduced`), and evaluate reports it as a warning;
the stage does not fail for it. The report's `how` records, per
threshold, the fitted value, the requests at the top score below it,
those within the margin, and the final margin (`ties`); `tie_margin` is
the margin used. Which precision the comparison uses is #132 (C6).

Only the benign half of validation is used: thresholds are set by false
positive rates. Test data is never read (spec 10.4).

Writes `WORK/calibrate/`: `candidate.swm` (which `evaluate` replays with
the fitted thresholds), `scores.jsonl` (one engine score per benign
validation request, for inspection) and `stage.json`, whose report holds
the thresholds, how each was reached, the resolution the data allows, and
a consistency check: the engine's request scores against the pipeline's
own (ONNX Runtime on the token tables, `data.request_scores`), which must
agree within `SCORE_TOLERANCE` (the same model and runtime on both sides),
and the windows the engine scored against the pipeline's count
(`data.window_counts`), which must be equal, or the training data and the
engine see different inputs. Each threshold's report carries the 95%
upper bound of its false positive rate on this many requests.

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
SCORE_TOLERANCE = 1e-4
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
    scores = np.array([o["score"] for o in scored], dtype=np.float64)
    partial = np.array([o["partial"] for o in scored], dtype=bool)
    thresholds, how = data.fit_thresholds(scores, partial)
    bad = [f"{s} {k}" for s, pair in how.items() for k, h in pair.items() if not h["attainable"]]
    if bad:
        raise StageError(f"no threshold up to 1 reaches the spec 9.4 rate for: {', '.join(bad)} "
                         f"({int(partial.sum())} benign requests over the window budget, "
                         f"{int((scores[~partial] >= 1.0).sum())} scoring 1)")
    bundlecheck.check_order(thresholds)

    # The engine against the pipeline's own scores and window counts of the same requests.
    table, _labels, _rep, rq = data.load(path, width, manifest, requests=True)
    rows = window_scores((work / "export" / "model.onnx").read_bytes(), table)
    own, own_partial = data.request_scores(rows, rq)
    own_windows = data.window_counts(rq)
    by_id = {i: (s, p, w) for i, s, p, w in zip(rq.ids, own, own_partial, own_windows)}
    diff, window_mismatch = 0.0, []
    for i, o in zip(ids, scored):
        s, p, w = by_id[i]
        if p != o["partial"] or w != o["windows"]:
            window_mismatch.append(f"{i}: engine {o['windows']} windows (partial {o['partial']}), "
                                   f"pipeline {w} (partial {bool(p)})")
        if not p:
            diff = max(diff, abs(s - o["score"]))
    if window_mismatch:
        raise StageError(f"the engine scored other windows than the pipeline for {len(window_mismatch)} requests "
                         "(training data and engine do not see the same inputs):\n" + "\n".join(window_mismatch[:20]))
    if diff > SCORE_TOLERANCE:
        raise StageError(f"the engine's request scores differ from the pipeline's by up to {diff:.3g}, more than "
                         f"{SCORE_TOLERANCE}: training data and engine do not see the same inputs")

    with open(out / "scores.jsonl", "w", encoding="utf-8") as f:
        for i, o in zip(ids, scored):
            f.write(json.dumps({"id": i, **o}, sort_keys=True) + "\n")
    n = len(scores)
    report = {
        "thresholds": thresholds,
        "how": how,
        "benign_requests": n,
        "resolution": 1.0 / n,
        "tie_margin": data.TIE_MARGIN,
        "partial_requests": int(partial.sum()),
        "engine_vs_pipeline_max_difference": diff,
        "engine_vs_pipeline_windows_equal": True,
        "score_quantiles": {q: float(np.quantile(scores, float(q))) for q in ("0.5", "0.9", "0.99", "0.999")},
        "max_benign_score": float(scores.max()),
        "candidate_sha256": sha256_file(cand),
        "note": ("rates below the resolution (1 / benign requests) cannot be measured on this set: their "
                 "thresholds sit just above the highest benign score that the allowed count excludes; "
                 "upper_bound_95 is the 95% Clopper-Pearson upper bound of each threshold's rate; each threshold "
                 "is placed more than tie_margin above the benign score it was fitted above, capped at 1 with a "
                 "reduced margin (how.ties.margin_reduced; issue #124), and how.ties says how far and what was "
                 "tied"),
    }
    inputs = {s + "/stage.json": sha256_file(work / s / "stage.json") for s in ("split", "export", "ingest")}
    write_stage(work, "calibrate", manifest, inputs, report)
    return report
