"""Model inputs and labels from the stage files (train, export, evaluate).

Reads a records file and its token table (training/README.md, "Token
tables") with NumPy and the standard library only: no shrike_core, so the
`train` stage runs wherever PyTorch does.

**Window labels** (W11, issue #102 point 1). A window gets a label from the
field it belongs to:

- every field of a benign record is benign;
- a record with `payload_fields` (a payload-list value, or a variant that
  augment placed into a request) labels the windows of those fields with the
  record's class, and every other field benign: the rest of a variant is the
  benign request augment built around the payload;
- an attack *request* without `payload_fields` (the attack lab, #22) does
  not say which field holds the attack, so its windows are left out of
  window-level training and counted (`attack_requests_skipped`). The
  request-level stages (calibrate, evaluate) still score such requests
  whole.

Rows are shared between fields with the same kind and value, so one row can
get two labels. A benign label wins over an attack label: the exact window
occurs in benign traffic, so flagging it would flag that traffic too (the
first real run had `Accept: */*`, sent by most API clients, labelled
`other_attack` because an LDAP fuzz list holds `*/*`). Between two attack
classes the first one seen wins. Both are counted in the report.
"""

import gzip
import json

import numpy as np

from . import records

BENIGN = 0
CLASSES = ("benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack")
CLASS_ID = {c: i for i, c in enumerate(CLASSES)}


def sequence_length(stage_doc):
    """Row width of a stage's token tables, from its stage.json (training/README.md)."""
    return stage_doc["report"]["shrike_core"]["tokens"]["sequence_length"]


def read_table(path, width):
    """A token table as a [rows, width] uint16 matrix."""
    with open(path, "rb") as f:
        data = gzip.decompress(f.read())
    a = np.frombuffer(data, dtype="<u2")
    if a.size % width:
        raise ValueError(f"{path}: {a.size} token ids is not a whole number of {width}-token rows")
    return a.reshape(-1, width)


def records_path_table(records_path):
    return records_path.with_name(records_path.name.removesuffix(".jsonl.gz") + ".tokens.gz")


class Requests:
    """Records reduced to what request-level scoring needs.

    `label[i]` is record i's class id, `refs[i]` its fields' (start, count)
    rows in field order (cleared fields left out), `ids[i]` its id, and
    `meta[i]` a few keys of the record (source, augment).
    """

    def __init__(self):
        self.ids, self.label, self.refs, self.meta = [], [], [], []

    def add(self, rec):
        self.ids.append(rec["id"])
        self.label.append(CLASS_ID[rec["label"]])
        self.refs.append([tuple(f["windows"]) for f in rec["fields"] if f["windows"][1] > 0])
        self.meta.append({"source": rec["source"], "augment": rec.get("augment"),
                          "request": rec.get("payload_fields") is None})

    def __len__(self):
        return len(self.ids)


def load(records_path, width, requests=False):
    """(table, row labels, report[, Requests]) of a records file and its token table.

    Row labels: -1 for a row no labelled field uses (never trained on).
    """
    table = read_table(records_path_table(records_path), width)
    labels = np.full(len(table), -1, dtype=np.int8)
    report = {"records": 0, "attack_requests_skipped": 0, "rows_benign_and_attack": 0,
              "rows_two_attack_classes": 0}
    reqs = Requests() if requests else None
    for rec in records.read_jsonl_gz(records_path):
        report["records"] += 1
        if reqs is not None:
            reqs.add(rec)
        cls = CLASS_ID[rec["label"]]
        payload = rec.get("payload_fields")
        if cls != BENIGN and payload is None:
            report["attack_requests_skipped"] += 1
            continue
        attack_fields = set(payload or ()) if cls != BENIGN else set()
        for i, f in enumerate(rec["fields"]):
            start, count = f["windows"]
            want = cls if i in attack_fields else BENIGN
            for r in range(start, start + count):
                have = labels[r]
                if have == -1 or have == want:
                    labels[r] = want
                elif want == BENIGN:
                    labels[r] = BENIGN
                    report["rows_benign_and_attack"] += 1
                elif have == BENIGN:
                    report["rows_benign_and_attack"] += 1
                else:
                    report["rows_two_attack_classes"] += 1
    used = labels >= 0
    report["rows"] = int(len(table))
    report["rows_labelled"] = int(used.sum())
    report["rows_per_class"] = {c: int((labels == i).sum()) for i, c in enumerate(CLASSES)}
    out = (table, labels, report)
    return out + (reqs,) if requests else out


def request_scores(row_scores, reqs, max_windows=32):
    """Each request's score: the highest window score over its first max_windows windows, in field order.

    The engine scores at most max_windows windows per request (spec 9.1)
    and raises a request over the budget to the detect threshold; `partial`
    marks those requests (none on the data so far, issue #102 point 4).
    """
    scores = np.zeros(len(reqs), dtype=np.float64)
    partial = np.zeros(len(reqs), dtype=bool)
    for i, refs in enumerate(reqs.refs):
        left, best = max_windows, 0.0
        for start, count in refs:
            take = min(count, left)
            if take:
                best = max(best, float(row_scores[start:start + take].max()))
            left -= take
            if take < count:
                partial[i] = True
                break
        scores[i] = best
    return scores, partial


def threshold_at_fpr(benign_scores, rate):
    """The lowest threshold at which at most floor(rate * n) of the n benign scores meet it (score >= t).

    With fewer benign requests than 1 / rate the allowed count is 0 and the
    threshold sits just above the highest benign score: the rate is then
    bounded by the data, not measured (`resolution` in the reports).
    Returns (threshold, allowed false positives, attainable): attainable
    is False when even a threshold of 1 lets more through (scores of 1).
    """
    s = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    n = len(s)
    allowed = int(np.floor(rate * n + 1e-9))
    if n == 0 or allowed >= n:
        return 0.0, allowed, True
    t = float(np.nextafter(s[allowed], np.inf))
    if t > 1.0:
        return 1.0, allowed, False
    return t, allowed, True


# Spec 9.4: request-level false positive rates on the benign validation set.
TARGET_RATES = {"low": {"detect": 1e-4, "block": 1e-5},
                "medium": {"detect": 1e-3, "block": 1e-4},
                "high": {"detect": 1e-2, "block": 1e-3}}


def fit_thresholds(benign_scores):
    """The six thresholds of spec 9.4 and how each was reached."""
    out, how = {}, {}
    for sens, pair in TARGET_RATES.items():
        out[sens], how[sens] = {}, {}
        for kind, rate in pair.items():
            t, allowed, ok = threshold_at_fpr(benign_scores, rate)
            out[sens][kind] = t
            met = int((np.asarray(benign_scores) >= t).sum())
            how[sens][kind] = {"target_rate": rate, "allowed": allowed, "at_or_above": met,
                               "measured_rate": met / len(benign_scores) if len(benign_scores) else None,
                               "attainable": ok}
    return out, how


def dumps(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"
