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
  With `payload_windows` (a payload inside a generated file, bodies.py,
  issue #217) only the windows that hold the payload get the class; a
  window with a smaller part of it gets no label, and the field's other
  windows are benign;
- an attack *request* without `payload_fields` (the attack lab, #22) does
  not say which field holds the attack, so its windows get no window label
  (counted as `attack_requests_skipped`: skipped by the window labels).
  With `bags=True` each such request becomes a *bag* for the
  multiple-instance loss of `train`: the windows the engine would score
  (the first `max_windows` in field order, a shared field once) minus every
  row that a benign field of a curated benign source also uses. Only a
  byte-identical (kind, value) is removed: a session header or path that
  the benign lab sends too. The training targets get little curated benign
  traffic (the attack-lab baseline), so most of a request's ordinary
  values (the tool's own session cookie, its header shape, #111, the
  application's paths, #114) stay candidates. A crawl or a neutral probe
  inside a tool's window is therefore still trained, as one attack window:
  this filter does not detect requests without an attack, and the label
  noise this leaves is not measured. A request with no candidate left is
  not trained and counted (`attack_requests_no_candidates`).
  **Browser-standard header values are never candidates** (issue #140):
  an `Accept`, `Accept-Language`, `Accept-Encoding` or `Accept-Charset`
  header whose whole value follows that header's standard list grammar
  (`text/html,application/xhtml+xml,*/*;q=0.8`, `en-US,en;q=0.5`,
  `gzip, deflate, br`) is the client's shape, not an attack. The grammar
  is narrower than RFC 9110: every type, subtype, coding and charset
  starts with a letter (or is `*` alone) and holds only letters, digits
  and `.+_-`; language tags are letters and digits in `-`-separated
  parts; the only parameters are `q` and token values of `v`, `charset`,
  `level`, `version` and `type`, never a quoted string; and the value is
  at most 512 bytes. 0.5.0's bags
  picked XSStrike's browser `Accept` as attack evidence and the model
  then scored `Accept: */*` at 0.2053, tying 7.9% of benign calibration
  0.02 below detect. A value outside that grammar stays a candidate,
  so a payload in one of these headers (shell, quote, path or template
  characters, a quoted parameter) is still attack evidence. Candidates left out this way are
  counted (`bag_candidates_browser_headers`).
  **A lab Referer or Origin is not a candidate either** (issue #270): the
  attack lab's tools send their target page as `Referer` (`http://dvwa.lab.test/vulnerabilities/exec/`),
  which says where the tool was, not what it sent; scoring already leaves
  these windows out (`scripts/diagnose.py`, `_lab_header`). Such a header
  stays a candidate when `labels.payload` finds a payload in it, so a
  payload appended to a lab URL is still evidence. Candidates left out
  this way are counted (`bag_candidates_lab_referers`). Each
  candidate carries its field's kind (and, for headers and cookies, its
  name) so `train` can report which fields the loss picks. The
  request-level stages (calibrate, evaluate) still score attack requests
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
import re

import numpy as np

from . import labels, records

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


# Names start with a letter (or are `*` alone); no shell, quote or path characters anywhere. Parameters are
# `q` and a few token-valued ones only: a quoted parameter value could hold anything (#143 review).
_NAME = rb"(?:\*|[A-Za-z][A-Za-z0-9.+_-]*)"
_QUALITY = rb"(?:[ \t]*;[ \t]*q=[01](?:\.[0-9]{0,3})?)"
_PARAM = rb"(?:" + _QUALITY + rb"|[ \t]*;[ \t]*(?:v|charset|level|version|type)=[A-Za-z0-9][A-Za-z0-9.+_-]*)"
_MEDIA = _NAME + rb"/" + _NAME
_LANGUAGE = rb"(?:\*|[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*)"


def _list(item):
    return re.compile(rb"[ \t]*" + item + rb"(?:[ \t]*,[ \t]*" + item + rb")*[ \t]*")


# Standard list grammars of the browser content-negotiation headers (RFC 9110, 12.5).
BROWSER_HEADERS = {
    b"accept": _list(_MEDIA + _PARAM + rb"*"),
    b"accept-language": _list(_LANGUAGE + _QUALITY + rb"?"),
    b"accept-encoding": _list(_NAME + _QUALITY + rb"?"),
    b"accept-charset": _list(_NAME + _QUALITY + rb"?"),
}
BROWSER_VALUE_MAX = 512


def browser_standard(f):
    """Whether a field is a browser content-negotiation header whose whole value follows its standard grammar."""
    if f["kind"] != "header":
        return False
    grammar = BROWSER_HEADERS.get(records.get_bytes(f, "name").lower())
    value = records.get_bytes(f, "decoded")
    return grammar is not None and 0 < len(value) <= BROWSER_VALUE_MAX and grammar.fullmatch(value) is not None


# The attack lab's own hosts (labs/attack): a Referer or Origin on one of them is where the tool was.
LAB_URL = re.compile(rb"^https?://[^/]*\.lab\.test(?:[:/?#]|$)", re.I)


def lab_header(f):
    """Whether a field is a Referer or Origin header whose value starts with a lab host's URL."""
    return (f["kind"] == "header" and records.get_bytes(f, "name").lower() in (b"referer", b"origin")
            and bool(LAB_URL.match(records.get_bytes(f, "decoded"))))


def lab_referer(f):
    """A lab Referer or Origin (lab_header) that carries no payload (labels.payload): never attack evidence."""
    return lab_header(f) and not labels.payload(f)


def engine_rows(fields, max_windows=32, with_fields=False):
    """The rows the engine scores for a record's fields: first max_windows, field order, a shared field once.

    With with_fields, a list of (row, field) instead.
    """
    out, seen, left = [], set(), max_windows
    for f in fields:
        start, count = f["windows"]
        if count == 0 or (start, count) in seen:
            continue
        seen.add((start, count))
        take = min(count, left)
        out.extend((r, f) if with_fields else r for r in range(start, start + take))
        left -= take
        if left == 0:
            break
    return out


def field_key(f):
    """How a picked field is counted: its kind, and for a header or cookie its lowercased name."""
    if f["kind"] in ("header", "cookie"):
        return f"{f['kind']}:{records.get_bytes(f, 'name').decode('utf-8', 'replace').lower()}"
    return f["kind"]


def load(records_path, width, manifest, requests=False, allow_test=False, bags=False, max_windows=32,
         benign_uses=False):
    """(table, row labels, report[, Requests][, bags][, benign uses]) of a records file and its token table.

    Row labels: -1 for a row no labelled field uses, or whose labels
    conflict without enough benign evidence (never trained on).
    With bags=True, also the bags of attack requests without
    `payload_fields`: a list of (candidate rows as an int64 array, class id,
    field key of each candidate (`field_key`)), see the module docstring.
    With benign_uses=True, also an int64 array: for each row, how many fields
    of benign records use it (a row twice in one record counts twice). `train`
    weights benign rows by it when `benign_weight` is `sqrt` or `log`.
    """
    table = read_table(records_path_table(records_path), width)
    report = {"records": 0, "attack_requests_skipped": 0, "rows_benign_and_attack": 0,
              "rows_two_attack_classes": 0, "conflicts": []}
    pending_bags = []                                  # (engine rows, class) of attack requests
    curated_benign = np.zeros(len(table), dtype=bool)  # rows a benign field of a curated benign source uses
    reqs = Requests() if requests else None
    attack = np.full(len(table), -1, dtype=np.int8)   # first attack class seen per row
    benign = np.zeros(len(table), dtype=bool)          # any benign field uses the row
    uses = np.zeros(len(table), dtype=np.int64)        # fields of benign records using the row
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
            if bags:
                pending_bags.append((engine_rows(rec["fields"], max_windows, with_fields=True), cls))
            continue
        attack_fields = set(payload or ()) if cls != BENIGN else set()
        trusted = cls == BENIGN and curated[src]
        for i, f in enumerate(rec["fields"]):
            start, count = f["windows"]
            if i in attack_fields:
                held = rec.get("payload_windows")
                if held is not None and count:
                    # A payload inside a file: the body's other windows are benign, and one that cuts it is neither.
                    rest = [r for r in range(count) if r not in held["holding"] and r not in held["touching"]]
                    benign[[start + r for r in rest]] = True
                for r in range(start, start + count) if held is None else [start + r for r in held["holding"]]:
                    if attack[r] == -1:
                        attack[r] = cls
                        first_field[r] = (rec, f)
                    elif attack[r] != cls:
                        report["rows_two_attack_classes"] += 1
            else:
                benign[start:start + count] = True
                if cls == BENIGN:
                    uses[start:start + count] += 1
                if trusted and count:
                    curated_benign[start:start + count] = True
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
    if requests:
        out += (reqs,)
    if bags:
        made, browser, lab = [], 0, 0
        for rows_, cls in pending_bags:
            kept = [(r, f) for r, f in rows_ if not curated_benign[r]]
            browser += sum(1 for _r, f in kept if browser_standard(f))
            kept = [(r, f) for r, f in kept if not browser_standard(f)]
            lab += sum(1 for _r, f in kept if lab_referer(f))
            kept = [(r, f) for r, f in kept if not lab_referer(f)]
            if kept:
                made.append((np.array([r for r, _f in kept], dtype=np.int64), cls, [field_key(f) for _r, f in kept]))
        report["attack_requests_bagged"] = len(made)
        report["attack_requests_no_candidates"] = len(pending_bags) - len(made)
        report["bag_candidates_browser_headers"] = browser
        report["bag_candidates_lab_referers"] = lab
        report["bags_per_class"] = {c: sum(1 for _r, k, _f in made if k == i) for i, c in enumerate(CLASSES) if i}
        report["bag_rows"] = int(len(set().union(*(set(r.tolist()) for r, _k, _f in made)))) if made else 0
        out += (made,)
    if benign_uses:
        out += (uses,)
    return out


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
        seen = set()
        for start, count in refs:
            # Fields of the same kind and value share their rows; the engine
            # scores such a field once per request (`SameAs`), and so here.
            if (start, count) in seen:
                continue
            seen.add((start, count))
            take = min(count, left)
            if take:
                best = max(best, float(row_scores[start:start + take].max()))
            left -= take
            if take < count:
                partial[i] = True
                break
        scores[i] = best
    return scores, partial


def window_counts(reqs, max_windows=32):
    """Windows the engine scores for each request: those of its distinct (kind, value) fields, at most max_windows."""
    out = np.zeros(len(reqs), dtype=np.int64)
    for i, refs in enumerate(reqs.refs):
        out[i] = min(max_windows, sum(c for _s, c in set(refs)))
    return out


def upper_bound_95(k, n):
    """The two-sided 95% Clopper-Pearson upper bound of a rate observed as k of n."""
    import math

    if n == 0 or k >= n:
        return 1.0
    logc = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) for i in range(k + 1)]

    def cdf(p):  # P(X <= k) for X ~ Binomial(n, p)
        lp, lq = math.log(p), math.log1p(-p)
        return sum(math.exp(c + i * lp + (n - i) * lq) for i, c in enumerate(logc))

    lo, hi = max(k / n, 1e-300), 1.0 - 1e-16
    for _ in range(200):
        mid = (lo + hi) / 2
        if cdf(mid) > 0.025:
            lo = mid
        else:
            hi = mid
    return hi


def threshold_at_fpr(benign_scores, rate, fixed=0):
    """The lowest threshold at which at most floor(rate * n) of n benign requests are false positives.

    `benign_scores` are the requests whose score decides (score >= t);
    `fixed` more requests count as false positives at every threshold
    (requests over the window budget, at a detect threshold) and use up
    the allowed count first; n = len(benign_scores) + fixed.
    With fewer benign requests than 1 / rate the allowed count is 0 and the
    threshold sits just above the highest benign score: the rate is then
    bounded by the data, not measured (`resolution` in the reports).
    Returns (threshold, allowed false positives, attainable): attainable
    is False when no threshold up to 1 lets few enough through.
    """
    s = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    n = len(s) + fixed
    allowed = int(np.floor(rate * n + 1e-9))
    if fixed > allowed:
        return 1.0, allowed, False
    left = allowed - fixed
    if left >= len(s):
        return 0.0, allowed, True
    t = float(np.nextafter(s[left], np.inf))
    if t > 1.0:
        return 1.0, allowed, False
    return t, allowed, True


# Issue #124: every threshold is placed more than TIE_MARGIN above the benign calibration score it was fitted
# above, so a drift of the scores of up to TIE_MARGIN (another machine, ONNX Runtime build or comparison
# precision) cannot carry a tied benign mass, or any benign score below the fitted threshold, across it.
# 0.02 is a policy choice tied to the bundle check, not a measured bound: it is the golden-vector tolerance
# of contract C6 (bundlecheck.GOLDEN_TOLERANCE, at most 0.02 per class probability, accepted when the
# difference is <= 0.02; a test keeps the two equal), the largest drift a bundle that passes its load checks
# may show on the golden vectors. It bounds nothing on other inputs, where a request score (a maximum over
# windows) may drift more. The drift measured so far is far smaller: 6.7e-6 between x86-64 and aarch64 on
# 0.3.0's golden vectors (#124).
TIE_MARGIN = 0.02


def with_margin(benign_scores, fitted, margin=TIE_MARGIN):
    """(threshold, capped): `fitted` raised to more than `margin` above the highest benign score below it.

    The raise is at most `margin` (plus a rounding step), so the
    sensitivities stay as far apart as their rates put them. Every benign
    score below the fitted threshold stays below the result after a drift
    of up to `margin` (score + margin < threshold, compared in float64 as
    the engine compares with `score >= threshold`), and scores above it can
    only drift down, so the false positive count the fitted threshold met
    holds under such a drift. When the result would be above 1 it is capped
    at 1.0 and `capped` is True: the margin is then smaller than `margin`,
    which calibrate records and evaluate reports as a warning (issue #124).
    """
    s = np.asarray(benign_scores, dtype=np.float64)
    below = s[s < fitted]
    if not below.size:
        return float(fitted), False
    x = float(below.max())
    t = max(float(fitted), x + margin)
    # Both forms, because float64 rounds them differently: the engine sees a drifted score `x + d`.
    while x + margin >= t or t - x <= margin:
        t = float(np.nextafter(t, np.inf))
    if t > 1.0:
        return 1.0, True
    return t, False


def tie_report(benign_scores, fitted, t, margin=TIE_MARGIN, capped=False):
    """What moving a threshold from `fitted` (just above a benign score) to `t` (with the margin) did.

    `top_below_fitted` is the highest benign score below the fitted
    threshold and `top_below_fitted_count` how many requests score exactly
    that (a tie when more than one: 622 at the path `/` in 0.3.0);
    `within_margin_of_fitted`: benign requests less than `margin` below
    the fitted threshold, which a drift of `margin` could carry across it;
    `margin_below`: the final threshold's distance to `top_below_fitted`
    (more than `margin` unless `capped`; benign scores between the fitted
    and the final threshold are ones the rate already allowed, and drifting
    down only removes them); `margin_reduced`: the threshold was capped at
    1.0, so `margin_below` is smaller than `margin_required`.
    """
    s = np.asarray(benign_scores, dtype=np.float64)
    below_fitted = s[s < fitted]
    top = float(below_fitted.max()) if below_fitted.size else None
    return {"fitted": float(fitted), "margin_required": margin,
            "top_below_fitted": top,
            "top_below_fitted_count": int((s == top).sum()) if top is not None else 0,
            "within_margin_of_fitted": int(((s < fitted) & (fitted - s < margin)).sum()),
            "margin_below": (float(t) - top) if top is not None else None,
            "margin_reduced": bool(capped),
            "raised_by": float(t) - float(fitted)}


# Spec 9.4: request-level false positive rates on the benign validation set.
TARGET_RATES = {"low": {"detect": 1e-4, "block": 1e-5},
                "medium": {"detect": 1e-3, "block": 1e-4},
                "high": {"detect": 1e-2, "block": 1e-3}}


def fit_thresholds(benign_scores, partial=None, margin=TIE_MARGIN):
    """The six thresholds of spec 9.4 and how each was reached.

    A request over the window budget (`partial`) is raised to the detect
    threshold by the engine and never blocked for it: it is a false positive
    at every detect threshold and does not count at a block threshold, so
    block thresholds are fitted on the other requests only.

    Each threshold is then placed `margin` above the score it was fitted
    above (`with_margin`, issue #124), so a score drift up to the
    golden-vector tolerance cannot carry benign requests below it across.
    `how` records the fitted value, the tied mass and the margin
    (`tie_report`). A threshold whose margin would take it above 1 is capped
    at 1.0 with a reduced margin (`margin_reduced`), never failed for it.
    """
    scores = np.asarray(benign_scores, dtype=np.float64)
    partial = np.zeros(len(scores), dtype=bool) if partial is None else np.asarray(partial, dtype=bool)
    whole = scores[~partial]
    n_partial = int(partial.sum())
    out, how = {}, {}
    for sens, pair in TARGET_RATES.items():
        out[sens], how[sens] = {}, {}
        for kind, rate in pair.items():
            fixed = n_partial if kind == "detect" else 0
            fitted, allowed, ok = threshold_at_fpr(whole, rate, fixed=fixed)
            t, capped = with_margin(whole, fitted, margin) if ok else (fitted, False)
            met = int((whole >= t).sum()) + fixed
            n = len(whole) + fixed
            out[sens][kind] = t
            how[sens][kind] = {"target_rate": rate, "requests": n, "allowed": allowed, "at_or_above": met,
                               "measured_rate": met / n if n else None,
                               "upper_bound_95": upper_bound_95(met, n), "attainable": ok,
                               "ties": tie_report(whole, fitted, t, margin, capped)}
    return out, how


def dumps(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"
