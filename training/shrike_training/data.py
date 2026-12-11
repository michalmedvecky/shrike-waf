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

A row is one window of one (kind, decoded value): fields of the same kind
with byte-identical values share their rows (training/README.md, "Token
tables"), so one row can get two labels. A common substring, or a window
inside a longer value, never does. When an attack field and a benign field
share a value:

- the row is benign if that value occurs in benign records of curated
  benign sources (manifest `kind: benign`) in at least two distinct groups:
  it is ordinary traffic, and flagging it would flag that traffic too (the
  first real run had `Accept: */*`, sent by most API clients, labelled
  `other_attack` because an LDAP fuzz list holds `*/*`);
- otherwise the row is not trained on (label -1). Benign occurrences from
  sources that are not curated (live `presumed_benign` traffic, honeypots)
  never turn a curated attack label into benign: an attacker who slipped a
  payload past the current model into such traffic would otherwise
  unlearn that exact payload.

Every such row is listed in the report (`conflicts`: kind, class, the value
for a public source, else its SHA-256), and `train` fails when they exceed
`MAX_CONFLICT_SHARE` of the attack rows, which points to a mislabelled
source. Between two attack classes the first one seen wins (counted).

**Leakage guard** (spec 10.4, "the pipeline enforces this by source
name"): `load` refuses a record whose source has `split: test` in the
manifest unless the caller is `evaluate` (`allow_test=True`), so the rule
holds where data is consumed, not only where it was split.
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


MAX_CONFLICT_SHARE = 0.01
MIN_BENIGN_GROUPS = 2


class LeakageError(ValueError):
    pass


def _value_label(f):
    """How a conflict row's value is shown: the value for a public source, else its SHA-256."""
    import hashlib

    raw = records.get_bytes(f, "decoded")
    return raw, hashlib.sha256(raw).hexdigest()


def load(records_path, width, manifest, requests=False, allow_test=False):
    """(table, row labels, report[, Requests]) of a records file and its token table.

    Row labels: -1 for a row no labelled field uses, or whose labels
    conflict without enough benign evidence (never trained on).
    """
    table = read_table(records_path_table(records_path), width)
    report = {"records": 0, "attack_requests_skipped": 0, "rows_benign_and_attack": 0,
              "rows_two_attack_classes": 0, "conflicts": []}
    reqs = Requests() if requests else None
    attack = np.full(len(table), -1, dtype=np.int8)   # first attack class seen per row
    benign = np.zeros(len(table), dtype=bool)          # any benign field uses the row
    groups = {}                                        # row -> curated benign groups (rows with an attack label only)
    first_field = {}                                   # row -> (record, field) of its first attack use
    curated, public = {}, {}
    pending = []                                       # benign rows of curated records, resolved after the pass
    for rec in records.read_jsonl_gz(records_path):
        report["records"] += 1
        src = rec["source"]
        if src not in curated:
            entry = manifest.source(src)
            if entry.get("split") == "test" and not allow_test:
                raise LeakageError(f"{records_path}: source {src} has split test in the manifest; only evaluate "
                                   "may read it (spec 10.4)")
            curated[src] = entry.get("kind") == "benign"
            public[src] = bool(entry.get("public_model"))
        if reqs is not None:
            reqs.add(rec)
        cls = CLASS_ID[rec["label"]]
        payload = rec.get("payload_fields")
        if cls != BENIGN and payload is None:
            report["attack_requests_skipped"] += 1
            continue
        attack_fields = set(payload or ()) if cls != BENIGN else set()
        trusted = cls == BENIGN and curated[src]
        for i, f in enumerate(rec["fields"]):
            start, count = f["windows"]
            if i in attack_fields:
                for r in range(start, start + count):
                    if attack[r] == -1:
                        attack[r] = cls
                        first_field[r] = (rec, f)
                    elif attack[r] != cls:
                        report["rows_two_attack_classes"] += 1
            else:
                benign[start:start + count] = True
                if trusted and count:
                    pending.append((start, count, rec.get("group", rec["id"])))
    for start, count, group in pending:
        for r in range(start, start + count):
            if attack[r] != -1:
                groups.setdefault(r, set()).add(group)
    labels = np.where(attack >= 0, attack, np.where(benign, BENIGN, -1)).astype(np.int8)
    for r in np.flatnonzero((attack >= 0) & benign):
        n = len(groups.get(int(r), ()))
        resolved = "benign" if n >= MIN_BENIGN_GROUPS else "not trained"
        labels[r] = BENIGN if n >= MIN_BENIGN_GROUPS else -1
        rec, f = first_field[int(r)]
        raw, digest = _value_label(f)
        report["conflicts"].append({
            "row": int(r), "kind": f["kind"], "class": CLASSES[int(attack[r])], "curated_benign_groups": n,
            "resolved": resolved,
            **({"value": raw.decode("utf-8", "replace")[:120]} if public[rec["source"]] else {"sha256": digest})})
    report["rows_benign_and_attack"] = len(report["conflicts"])
    used = labels >= 0
    report["rows"] = int(len(table))
    report["rows_labelled"] = int(used.sum())
    report["rows_attack"] = int((attack >= 0).sum())
    report["rows_per_class"] = {c: int((labels == i).sum()) for i, c in enumerate(CLASSES)}
    out = (table, labels, report)
    return out + (reqs,) if requests else out


def check_conflicts(report, name):
    """Fails when conflicting rows exceed MAX_CONFLICT_SHARE of the attack rows (a mislabelled source)."""
    n, attack_rows = len(report["conflicts"]), report["rows_attack"]
    if attack_rows and n > MAX_CONFLICT_SHARE * attack_rows:
        raise ValueError(f"{name}: {n} rows are both attack and benign, more than {MAX_CONFLICT_SHARE:.0%} of "
                         f"{attack_rows} attack rows; a source is probably mislabelled (see the report's conflicts)")


def request_scores(row_scores, reqs, max_windows=32):
    """Each request's score: the highest window score over its first max_windows windows, in field order.

    The engine scores at most max_windows windows per request (spec 9.1)
    and raises a request over the budget to the detect threshold; `partial`
    marks those requests (none on the data so far, issue #102 point 4).
    A partial request counts as a detection, never as a block: the engine
    blocks only when the scored windows reach the block threshold
    (`engine-ml` `decide`), so block-level numbers use `scores` alone.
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
