"""Stage `evaluate` (spec 10.2, 11.3): the evaluation report, through the real engine.

Replays the test set (spec 10.4) through the ML engine with the candidate
bundle of `calibrate` and the fitted `medium` thresholds (`replay`): a
request counts as blocked when the engine's verdict is `block`, and as
detected when its score reaches the detect threshold or it is over the
window budget (the engine raises those to detect, never to block). Writes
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
  (the gate of at most 0.1% of attack fields) and left out of detection
  (a divergence from spec 11.3, training/README.md). Only fields known to
  hold the attack count: a payload-list value, and the field of a recorded
  attack request that `attackfield.py` names (issue #218). Requests whose
  every field the prefilter cleared are counted here too, or the gate
  would leave out its own failures; `attack_fields` in the report says per
  tool how many requests have a known field, and why the others have none;
- **attack requests with no prefilter-flagged field** (issue #110): a
  recorded attack request whose every field the prefilter cleared (a
  crawl, a plain first request, a neutral probe inside a tool's window)
  is neither benign nor attack. It is left out of detection and reported
  as a count of its own, per source and per tool
  (`unflagged_requests`);
- **recorded requests set aside, per template, recon** (issues #153 and
  #157, rules on the request, never a score; `labels.py`):
  - a nuclei tag-run request is labelled by the templates that could
    have sent it (`labels.nuclei_label`, from
    `data/nuclei-template-paths.tsv`), not by the run's tag;
  - a recorded request that carries nothing a payload needs is not scored
    as an attack, `payload_free` or `uninspected` (a file upload, an `.svg`
    or an opaque SAML message, a part the MVP does not inspect), reported
    per reason, class and tool (`attack.set_aside`). xss keeps the rule of
    issue #153 (`xss_payload`): a metacharacter, entity, escape or
    encoding, a call, separator, traversal or URL, also inside a value
    that decodes as base64 to text; XSStrike sends 323 of its 726 test
    requests without one at 0.6.0. The other classes add a file an
    attack reads, SQL, shell, callable, expression and template syntax,
    an open-redirect path or an outside host, also base64- or tilde-hex
    encoded, in every field (`labels.payload`); sqlmap, ghauri and commix
    are never set aside. The rules err wide: a false match keeps a
    request in the attack set, which is safe. Decision 0016 has the
    measured residual;
  - a payload-free request of a scanner (nikto's and ZAP's probes for
    files and pages, with no payload in them) is class `recon`: its
    detection is reported (`attack.recon`), it is never in a gate;
  - a request whose only payload is a server-side script's file name in
    an upload or a file parameter (`labels.script_upload`, decision 0018)
    is class `upload`: reported like recon (`attack.upload`), never in a
    gate. The engine does not read a multipart file part (spec 3.2), so
    the attack, the file's contents, is never in the bytes it scores. The
    gates are measured with these requests out; every report also gives
    the attack set with them in (`attack.uploads_in`: all classes, each
    class, and the classes of decision 0017 without their tools), and the
    report states both.
  The attack set and the gates use this per-template basis; the current
  basis (recorded labels, only xss set aside) is reported beside it
  from the same scores (`attack.both_bases`), so the change of basis
  stays traceable;
- **header values training never saw** (a shortcut report, not a gate):
  a recorded attack request whose flagged header (`Referer`, `Origin`,
  ...) holds a value that no train or validation request holds is
  replayed again without those headers. `Content-Type` and
  `Content-Encoding` are never stripped, because the body is parsed by
  them. The difference, gross (lost and gained) and net, overall and per
  tool, is how much detection rests on them (`attack.unseen_headers`).
  0.3.0 blocked 244 commix requests only through the attack lab's
  `Referer: http://mutillidae.lab.test/index.php`, a property of the
  recording, not of the attack. A header that carries the payload
  (Shellshock in `User-Agent`) is counted too. Values of a source that is
  not public are described by a non-reversible shape instead (`plain
  URL`, `plain text` or `metacharacters`, a length bucket, and whether a
  lab host is named), so a reader can tell a recording's `Referer` from a
  payload;
- **benign canaries** (issue #125, `canaries.py`): every time zone name
  of the tz database in a form field, a query parameter and a JSON body,
  replayed like the test set; blocked and detected counts, per place, and
  the blocked values. A report and a known weakness when any is blocked,
  never a gate;
- **referer and traversal probes** (`probes.py`, not gates): ordinary
  referers on invented `.com`, `.org` and `.net` hosts (do the reserved
  domain `referers` hard negatives transfer?), and absolute-path
  traversal targets (a tripwire for the `folders` family);
- **common `Accept` values** (`probes.py`, issue #140): each value's
  score in an `Accept` header of a plain request, against the baseline
  without one; a value that comes within the tie margin (issue #124) of
  the medium detect threshold is a known weakness;
- **benign mass near a threshold** (issue #140): for every sensitivity
  and kind, how many benign calibration and benign test requests score
  within the tie margin below the threshold (benign test requests the
  engine already detects as partial left out), and the largest exact tie
  among them. A drift of that margin, in the scores or in the threshold,
  flags all of them. When either set has at least NEAR_THRESHOLD_SHARE of
  its requests there, it is a known weakness (0.5.0: 992 calibration and
  2,795 test requests at `Accept: */*`, 0.02 below detect);
- **cmdi without commix** (decision 0017): the per-class gate for cmdi
  must pass on all cmdi requests and on those of every other tool than
  commix, each with at least 500 requests, else it is `not measured`;
- **gates** of spec 11.3, each `pass`, `fail`, `not measured` or `not
  applicable`. A gate without test data does not pass. The false positive
  gate on fewer benign requests than the one million of spec 10.3 is `not
  measured`, unless its false blocks already exceed what 0.02% of a
  million allows (200): then no larger set can pass it, and it is `fail`.
  The regression gate is `not applicable` without a previous release.
  `gates_passed` is true only when every applicable gate passed on data of
  the size the spec requires.

For information only, never a gate: the same numbers on the validation
attacks and on validation attacks under the evasion transforms (the
"validation proxy"). Validation is held out from training by file, but
shares payload families with it, and its benign half set the thresholds,
so these numbers are optimistic; they are reported because the test set
holds no attacks yet (no attack lab recordings, issue #22).

The Core Rule Set comparison of spec 11.3 needs the ModSecurity engine
(M3) and is listed as not measured.
"""

import collections
import hashlib
import json
import re

import numpy as np

from . import attackfield, bodies, canaries, data, hardneg, labels, probes, records, replay, split
# The rules of issues #153 (xss) and #157 (every class, per template, recon) live in labels.py; the xss names stay
# importable from here.
from .labels import XSS_SET_ASIDE, xss_payload, xss_set_aside  # noqa: F401
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .transforms import EVASION

MILLION = 1_000_000
NEAR_THRESHOLD_SHARE = 0.01
NEAR_THRESHOLD_TOLERANCE = 1e-9
GATES = {"fpr": 0.0002, "detection": 0.90, "per_class": 0.80, "per_class_min_samples": 500, "evasion": 0.70,
         "prefilter": 0.001, "regression": 0.01}
# Decision 0017: the per-class gate of these classes must also pass without the requests of these tools, whose test
# payloads are nearly all in training too.
CLASS_GATE_WITHOUT = {"cmdi": ("commix",)}


def _rate(hits, n):
    return float(hits) / n if n else None


class Set:
    """Requests of one evaluation set and what each one is."""

    def __init__(self, name):
        self.name, self.requests, self.label, self.group, self.tool = name, [], [], [], []
        self.current = []  # (class, set-aside reason) on the current basis (issue #153)

    def add(self, req, label, group=None, tool=None, current=None):
        self.requests.append(req)
        self.label.append(label)
        self.group.append(group)
        self.tool.append(tool)
        self.current.append(current or (label, None))


def _attack_sets(raw, path, name, report, set_aside=None, recon=None, upload=None):
    """(requests set, cleared count, attack fields) of the attack records of a split file, on the per-template basis
    (labels.evaluation_label, issue #157).

    Recorded requests set aside (`payload_free`, `uninspected`) are counted in report per reason, class and tool,
    and added to set_aside[reason] (a Set) when set_aside is given; recon requests likewise, to recon, and script
    uploads (`labels.script_upload`, decision 0018) to upload, each with its per-template class. Each request of
    every Set also carries its class and set-aside reason on the current basis (issue #153), for `_both_bases`.
    """
    s = Set(name)
    cleared = fields = 0
    unflagged = {"requests": 0, "per_source": {}, "per_tool": {}}
    report["unflagged_requests"] = unflagged
    aside = {r: {"requests": 0, "per_class": {}} for r in labels.SET_ASIDE}
    report["set_aside_requests"] = aside
    rc = {"requests": 0, "per_tool": {}}
    report["recon_requests"] = rc
    up = {"requests": 0, "per_class": {}}
    report["upload_requests"] = up
    relabelled = collections.Counter()
    known = report["attack_fields"] = {}
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign":
            continue
        if rec.get("payload_fields") is None:
            # The prefilter count, before the unflagged requests are left out.
            tool = split.tool_of(rec)
            index, why = attackfield.attack_field(rec, tool)
            k = known.setdefault(tool or "(none)", {"requests": 0, "found": 0, "cleared": 0, "not_found": {}})
            k["requests"] += 1
            if index is None:
                k["not_found"][why] = k["not_found"].get(why, 0) + 1
            else:
                fields += 1
                k["found"] += 1
                if rec["fields"][index]["windows"][1] == 0:
                    cleared += 1
                    k["cleared"] += 1
        if split.unflagged(rec):
            # Neither benign nor attack (issue #110): counted, not scored.
            tool = split.tool_of(rec) or "(none)"
            unflagged["requests"] += 1
            unflagged["per_source"][rec["source"]] = unflagged["per_source"].get(rec["source"], 0) + 1
            unflagged["per_tool"][tool] = unflagged["per_tool"].get(tool, 0) + 1
            continue
        if rec.get("payload_fields") is None:
            tool = split.tool_of(rec)
            label, reason = labels.evaluation_label(rec, tool)
            current = (rec["label"], xss_set_aside(rec))
            shown = tool or "(none)"
            if reason == labels.RECON:
                # A scanner's request with no payload: reported apart, never in a gate.
                rc["requests"] += 1
                rc["per_tool"][shown] = rc["per_tool"].get(shown, 0) + 1
                if recon is not None:
                    recon.add(raw.request(rec), labels.RECON, "recorded", shown, current)
                continue
            if label != rec["label"]:
                relabelled[f"{rec['label']} -> {label}"] += 1
            if reason:
                # Not scored as an attack (issues #153, #157): counted, and scored apart when asked.
                c = aside[reason]["per_class"].setdefault(label, {"requests": 0, "per_tool": {}})
                aside[reason]["requests"] += 1
                c["requests"] += 1
                c["per_tool"][shown] = c["per_tool"].get(shown, 0) + 1
                if set_aside is not None:
                    set_aside[reason].add(raw.request(rec), label, "recorded", shown, current)
                continue
            if labels.script_upload(rec, tool):
                # Decision 0018: only a script's file name, whose file the engine never reads; reported, not gated.
                c = up["per_class"].setdefault(label, {"requests": 0, "per_tool": {}})
                up["requests"] += 1
                c["requests"] += 1
                c["per_tool"][shown] = c["per_tool"].get(shown, 0) + 1
                if upload is not None:
                    upload.add(raw.request(rec), label, "recorded", shown, current)
                continue
            s.add(raw.request(rec), label, "recorded", tool, current)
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
    report["relabelled_requests"] = dict(sorted(relabelled.items()))
    return s, cleared, fields


# Headers the normaliser reads to split a body into fields. They are never stripped: without a held-out
# `Content-Type` a form or multipart payload would become another field, and its loss would look like a shortcut.
BODY_HEADERS = frozenset({b"content-type", b"content-encoding"})
PLAIN_URL = re.compile(rb"^https?://[a-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]*)*(\?[A-Za-z0-9=&._~-]*)?$", re.I)
PLAIN_TEXT = re.compile(rb"^[A-Za-z0-9 ._/,:;()+=*-]*$")
LAB_HOST = re.compile(rb"[a-z0-9-]\.lab\.test(?![a-z0-9-])", re.I)


def _digest(name, value):
    return hashlib.blake2b(name + b"\0" + value, digest_size=16).digest()


def _seen_headers(paths):
    """Digests of (lowercased name, decoded value) of every header field of these records files (16 bytes each)."""
    seen = set()
    for path in paths:
        for rec in records.read_jsonl_gz(path):
            seen.update(_digest(records.get_bytes(f, "name").lower(), records.get_bytes(f, "decoded"))
                        for f in rec["fields"] if f["kind"] == "header")
    return seen


def value_shape(value):
    """A non-reversible description of a header value: its kind, a length bucket, and whether it names a lab host.

    Kinds: `plain URL` (an absolute http(s) URL of plain characters, the shape of a lab `Referer`), `plain text`
    (letters, digits, spaces and `._/,:;()+=*-`, the shape of a user agent) and `metacharacters` (anything else:
    quotes, `<>`, `$`, `|`, `{}`, `%`, backslash, control or non-ASCII bytes, the shape of most payloads).
    """
    kind = "plain URL" if PLAIN_URL.match(value) else "plain text" if PLAIN_TEXT.match(value) else "metacharacters"
    length = "under 32" if len(value) < 32 else "32 to 127" if len(value) < 128 else "128 or more"
    return {"kind": kind, "length": length, "lab_host": bool(LAB_HOST.search(value))}


def unseen_header_names(rec, seen):
    """(names to strip, unseen values), the names lowercased: the record's flagged header fields whose value
    no train or validation request holds, except the body headers (BODY_HEADERS), which are kept."""
    unseen = [(records.get_bytes(f, "name").lower(), records.get_bytes(f, "decoded")) for f in rec["fields"]
              if f["kind"] == "header" and f["windows"][1]]
    unseen = [(n, v) for n, v in unseen if _digest(n, v) not in seen]
    return {n for n, _v in unseen if n not in BODY_HEADERS}, unseen


def without_headers(req, names):
    """The raw request without its headers of these lowercased names: every header of the name, including one
    whose value training holds when it shares the name with an unseen one (a rare repeated header)."""
    return dict(req, headers=[h for h in req["headers"] if records.get_bytes(h, "name").lower() not in names])


def _unseen_header_sets(raw, path, seen, manifest):
    """Recorded attack requests with a flagged header value no train or validation request holds.

    Returns the requests as recorded and without those headers (two Sets, in the same order), a list per
    request of whether every stripped value is a plain URL, per header counts, per value counts (the value
    for a public source, else `value_shape`) and the number of requests whose unseen body header was kept.
    """
    s, w = Set("attack-test-unseen-headers"), Set("attack-test-without-unseen-headers")
    plain_only, per_header, per_value, kept = [], collections.Counter(), collections.Counter(), 0
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign" or split.unflagged(rec) or rec.get("payload_fields") is not None:
            continue
        tool = split.tool_of(rec)
        label, reason = labels.evaluation_label(rec, tool)
        if reason or labels.script_upload(rec, tool):
            continue  # set aside, recon (issue #157) or upload (decision 0018): not in the attack set
        names, unseen = unseen_header_names(rec, seen)
        kept += any(n in BODY_HEADERS for n, _v in unseen)
        if not names:
            continue
        stripped = {(n, v) for n, v in unseen if n in names}
        req = raw.request(rec)
        s.add(req, label, "recorded", tool)
        w.add(without_headers(req, names), label, "recorded", tool)
        plain_only.append(all(PLAIN_URL.match(v) for _n, v in stripped))
        public = bool(manifest.source(rec["source"]).get("public_model"))
        for n, v in stripped:
            name = n.decode("utf-8", "replace")
            per_header[name] += 1
            shown = v.decode("utf-8", "replace")[:120] if public else json.dumps(value_shape(v), sort_keys=True)
            per_value[(name, shown, public)] += 1
    return s, w, plain_only, per_header, per_value, kept


def _unseen_report(s, scored, plain_only, per_header, per_value, kept, attacks, a_block, a_detect):
    """How much of the attack detection rests on header values training never saw: gross and net counts."""
    (b1, d1), (b2, d2) = scored
    n = len(attacks.requests)
    plain = np.array(plain_only, dtype=bool)
    out = {"requests": len(s.requests), "body_header_kept_requests": kept,
           "per_header": dict(per_header.most_common()),
           "values": [dict({"header": h, "requests": k}, **({"value": v} if pub else {"shape": json.loads(v)}))
                      for (h, v, pub), k in per_value.most_common(10)],
           "blocked": int(b1.sum()), "blocked_without": int(b2.sum()),
           "detected": int(d1.sum()), "detected_without": int(d2.sum())}
    for kind, x, y, hits in (("block", b1, b2, a_block), ("detect", d1, d2, a_detect)):
        lost, gained = x & ~y, y & ~x
        out[f"lost_at_{kind}"], out[f"gained_at_{kind}"] = int(lost.sum()), int(gained.sum())
        out[f"net_at_{kind}"] = int(lost.sum() - gained.sum())
        out[f"detection_at_{kind}_without"] = _rate(hits.sum() - lost.sum() + gained.sum(), n)
        if kind == "block":
            out["lost_at_block_plain_url_only"] = int((lost & plain).sum()) if len(plain) else 0
    tools = collections.defaultdict(lambda: {"lost_at_block": 0, "gained_at_block": 0,
                                             "lost_at_detect": 0, "gained_at_detect": 0})
    for t, c, x1, x2, y1, y2 in zip(s.tool, s.label, b1, b2, d1, d2):
        k = f"{t}/{c}" if t else c
        tools[k]["lost_at_block"] += int(x1 and not x2)
        tools[k]["gained_at_block"] += int(x2 and not x1)
        tools[k]["lost_at_detect"] += int(y1 and not y2)
        tools[k]["gained_at_detect"] += int(y2 and not y1)
    out["per_tool_and_class"] = {k: v for k, v in sorted(tools.items()) if any(v.values())}
    return out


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


def _score(cand, s, workers, log, t, scores=False):
    """(blocked, detected[, scores]) per request, from the engine's verdicts at the thresholds t."""
    if s.requests:
        log(f"evaluate: replaying {len(s.requests)} requests of {s.name}")
    out = replay.score(cand, s.requests, workers, thresholds=t)
    blocked = np.array([o["verdict"] == "block" for o in out], dtype=bool)
    detected = np.array([o["score"] >= t["detect"] or o["partial"] for o in out], dtype=bool)
    if scores:
        return blocked, detected, np.array([o["score"] for o in out], dtype=np.float64)
    return blocked, detected


def near_thresholds(thresholds, margin, sets):
    """Per sensitivity and kind, the benign requests of each set scoring in [threshold - margin, threshold).

    sets: {name: array of request scores}. A drift of `margin` flags all of them (issue #140). `flagged`
    lists the thresholds where a set has at least NEAR_THRESHOLD_SHARE of its requests in that band.
    """
    out, flagged = {}, []
    for sens, pair in sorted(thresholds.items()):
        for kind, t in sorted(pair.items()):
            entry = {"threshold": t}
            for name, v in sets.items():
                # calibrate sets a threshold at fitted + margin, so a tie at the fitted score sits at t - margin
                # up to float rounding (0.5.0: 2e-17 below it); the tolerance keeps it in the band.
                band = v[(v >= t - margin - NEAR_THRESHOLD_TOLERANCE) & (v < t)]
                values, counts = np.unique(band, return_counts=True)
                top = int(counts.argmax()) if counts.size else None
                entry[name] = {"requests": int(band.size), "share": _rate(band.size, v.size),
                               "largest_tie": int(counts[top]) if top is not None else 0,
                               "largest_tie_score": float(values[top]) if top is not None else None}
                if v.size and band.size >= NEAR_THRESHOLD_SHARE * v.size:
                    flagged.append({"sensitivity": sens, "kind": kind, "set": name, **entry[name]})
            out[f"{sens} {kind}"] = entry
    return {"margin": margin, "share": NEAR_THRESHOLD_SHARE, "thresholds": out, "flagged": flagged}


def _accept_values(cand, workers, log, t, margin):
    """Each common Accept value's score (probes.py), and the values within the margin of medium detect."""
    reqs = [probes.accept_request(v) for v in probes.ACCEPT_VALUES] + [probes.accept_request(None)]
    log(f"evaluate: replaying {len(reqs)} requests of accept-values")
    out = replay.score(cand, reqs, workers, thresholds=t)
    values = {v: {"score": o["score"], "blocked": o["verdict"] == "block",
                  "detected": o["score"] >= t["detect"] or o["partial"]}
              for v, o in zip(probes.ACCEPT_VALUES, out)}
    return {"values": values, "baseline_score": out[-1]["score"], "margin": margin,
            "near_detect": sorted((v for v, x in values.items()
                                   if x["score"] >= t["detect"] - margin - NEAR_THRESHOLD_TOLERANCE),
                                  key=lambda v: (-values[v]["score"], v))}


def _set_aside_report(s, block, detect, idx=None):
    """Requests set aside for one reason, or recon (issues #153, #157): blocked and detected, in all and per tool.
    Never a gate. idx: the indices of s to count (all by default)."""
    idx = range(len(s.requests)) if idx is None else idx
    per = {}
    for i in idx:
        x = per.setdefault(s.tool[i], {"requests": 0, "blocked": 0, "detected": 0})
        x["requests"] += 1
        x["blocked"] += int(block[i])
        x["detected"] += int(detect[i])
    return {"requests": sum(x["requests"] for x in per.values()),
            "blocked": sum(x["blocked"] for x in per.values()), "detected": sum(x["detected"] for x in per.values()),
            "per_tool": dict(sorted(per.items()))}


def _set_aside_per_class(s, block, detect):
    """_set_aside_report per class of the set-aside requests of one reason."""
    by = collections.defaultdict(list)
    for i, c in enumerate(s.label):
        by[c].append(i)
    return {c: _set_aside_report(s, block, detect, by[c]) for c in data.CLASSES[1:] if c in by}


def _basis(labels_, block, detect):
    """Detection at block and detect, in all and per class, of (class, blocked, detected) rows."""
    n = len(labels_)
    out = {"requests": n, "detection_at_block": _rate(sum(int(b) for b in block), n),
           "detection_at_detect": _rate(sum(int(d) for d in detect), n), "per_class": {}}
    for c in data.CLASSES[1:]:
        xs = [i for i, x in enumerate(labels_) if x == c]
        if xs:
            out["per_class"][c] = {"samples": len(xs), "rate": _rate(sum(int(block[i]) for i in xs), len(xs)),
                                   "rate_at_detect": _rate(sum(int(detect[i]) for i in xs), len(xs))}
    return out


def _both_bases(scored):
    """The attack test set on both bases, from the same scored requests (issue #157): `current` (recorded labels,
    xss set aside by issue #153's rule, scanners' requests in) and `per_template` (the gate basis).

    scored: [(Set, block, detect)] of the per-template attack set, the set-aside sets and the recon set.
    """
    cur, new = [], []
    for i, (s, block, detect) in enumerate(scored):
        for j, (label, reason) in enumerate(s.current):
            if reason is None:
                cur.append((label, block[j], detect[j]))
            if i == 0:
                new.append((s.label[j], block[j], detect[j]))
    return {"current": _basis(*zip(*cur)) if cur else _basis([], [], []),
            "per_template": _basis(*zip(*new)) if new else _basis([], [], [])}


def _per_source(s, block, detect):
    """False positives at block and at detect, per benign test source."""
    src = np.array(s.group, dtype=object)
    out = {}
    for name in sorted(set(s.group)):
        m = src == name
        n = int(m.sum())
        out[name] = {"requests": n, "false_positives_at_block": int(block[m].sum()),
                     "false_positive_rate": _rate(block[m].sum(), n),
                     "false_positives_at_detect": int(detect[m].sum()),
                     "false_positive_rate_at_detect": _rate(detect[m].sum(), n)}
    return out


def _detection(s, hit, det):
    labels, groups = np.array(s.label, dtype=object), np.array(s.group, dtype=object)
    per_class = {c: {"samples": int((labels == c).sum()), "rate": _rate(hit[labels == c].sum(), (labels == c).sum())}
                 for c in data.CLASSES[1:] if (labels == c).any()}
    per_group = {g: {"samples": int((groups == g).sum()), "rate": _rate(hit[groups == g].sum(), (groups == g).sum())}
                 for g in sorted(set(s.group)) if g is not None}
    # Recorded attack-lab requests, per (tool, class): which tools a class's rate rests on.
    tools = np.array([f"{t}/{c}" if t else None for t, c in zip(s.tool, s.label)], dtype=object)
    per_tool = {k: {"samples": int((tools == k).sum()), "rate": _rate(hit[tools == k].sum(), (tools == k).sum())}
                for k in sorted({t for t in tools if t is not None})}
    return {"requests": len(s.requests), "detection_at_block": _rate(hit.sum(), len(hit)),
            "detection_at_detect": _rate(det.sum(), len(det)), "per_class": per_class, "per_group": per_group,
            "per_tool_and_class": per_tool}


def _uploads_in(attacks, upload, a_block, a_detect, u_block, u_detect):
    """The per-template attack set with the uploads in (decision 0018): all classes, each class, and the classes of
    decision 0017 without their tools. Never a gate; reported beside the gate numbers."""
    both = Set("attack-test-uploads-in")
    for x in (attacks, upload):
        both.requests += x.requests
        both.label += x.label
        both.group += x.group
        both.tool += x.tool
        both.current += x.current
    block = np.concatenate([np.asarray(a_block, dtype=bool), np.asarray(u_block, dtype=bool)])
    detect = np.concatenate([np.asarray(a_detect, dtype=bool), np.asarray(u_detect, dtype=bool)])
    d = _detection(both, block, detect)
    return {"requests": d["requests"], "detection_at_block": d["detection_at_block"],
            "detection_at_detect": d["detection_at_detect"], "per_class": d["per_class"],
            "per_class_without_tools": _without_tools(both, block)}


def _without_tools(s, hit):
    """Detection per class of CLASS_GATE_WITHOUT on its requests from every other tool (decision 0017)."""
    out = {}
    for c, tools in CLASS_GATE_WITHOUT.items():
        hits = [bool(h) for h, cls, t in zip(hit, s.label, s.tool) if cls == c and t not in tools]
        out[c] = {"without": list(tools), "samples": len(hits), "rate": _rate(sum(hits), len(hits))}
    return out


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
    b_block, b_detect, b_scores = _score(cand, benign, workers, log, t, scores=True)
    n_benign = len(b_block)
    fp_block = int(b_block.sum())
    fp_detect = int(b_detect.sum())
    rep["benign"] = {"requests": n_benign, "false_positives_at_block": fp_block,
                     "false_positive_rate": _rate(fp_block, n_benign),
                     "false_positives_at_detect": fp_detect, "false_positive_rate_at_detect": _rate(fp_detect, n_benign),
                     "sources": sorted(set(benign.group)),
                     "per_source": _per_source(benign, b_block, b_detect),
                     "resolution": 1.0 / n_benign if n_benign else None}

    # Attack test requests, and the prefilter count.
    side = {}
    aside = {r: Set(f"attack-test-{r.replace('_', '-')}") for r in labels.SET_ASIDE}
    recon = Set("attack-test-recon")
    upload = Set("attack-test-upload")
    attacks, cleared, attack_fields = _attack_sets(raw, work / "split" / "test.jsonl.gz", "attack-test", side, aside,
                                                   recon, upload)
    a_block, a_detect = _score(cand, attacks, workers, log, t)
    rep["attack"] = _detection(attacks, a_block, a_detect)
    rep["attack"].update(side)
    rep["attack"]["per_class_without_tools"] = _without_tools(attacks, a_block)
    scored = [(attacks, a_block, a_detect)] + [
        (x, *(_score(cand, x, workers, log, t) if x.requests else ([], []))) for x in (*aside.values(), upload, recon)]
    rep["attack"]["set_aside"] = {r: _set_aside_per_class(x, b, d) for r, (x, b, d) in zip(aside, scored[1:])}
    rep["attack"]["recon"] = _set_aside_report(*scored[-1])
    _u, u_block, u_detect = scored[-2]
    rep["attack"]["upload"] = dict(_set_aside_report(upload, u_block, u_detect),
                                   per_class=_set_aside_per_class(upload, u_block, u_detect))
    rep["attack"]["uploads_in"] = _uploads_in(attacks, upload, a_block, a_detect, u_block, u_detect)
    rep["attack"]["both_bases"] = _both_bases(scored)
    # Shortcut report: detection that rests on header values training never saw.
    seen = _seen_headers([work / "split" / "train.jsonl.gz", work / "split" / "validation.jsonl.gz"])
    s, w, plain_only, per_header, per_value, kept = _unseen_header_sets(
        raw, work / "split" / "test.jsonl.gz", seen, manifest)
    rep["attack"]["unseen_headers"] = _unseen_report(
        s, (_score(cand, s, workers, log, t), _score(cand, w, workers, log, t)), plain_only, per_header, per_value,
        kept, attacks, a_block, a_detect)
    rep["attack"]["fields"] = attack_fields
    rep["attack"]["fields_cleared_by_prefilter"] = cleared

    # Evasion subset, rebuilt from augment.
    evasion = Set("evasion")
    errors = []
    for rec in records.read_jsonl_gz(work / "augment" / "test-evasion.jsonl.gz"):
        req = replay.variant_request(raw, rec)
        errors += replay.check_variant(rec, req)
        evasion.add(req, rec["label"], rec["augment"]["transform"],
                    split.tool_of(dict(rec, id=rec["augment"]["of"])))
    if errors:
        raise StageError("evasion requests could not be rebuilt:\n" + "\n".join(errors[:20]))
    if not evasion.requests:
        log("evaluate: warning: the evasion subset is empty, its gate is not measured")
    rep["evasion"] = _detection(evasion, *_score(cand, evasion, workers, log, t))

    # Validation proxy (information only).
    vpath = work / "split" / "validation.jsonl.gz"
    vside = {}
    vattacks, vcleared, vfields = _attack_sets(raw, vpath, "validation-proxy", vside)
    rep["validation_proxy"] = _detection(vattacks, *_score(cand, vattacks, workers, log, t))
    rep["validation_proxy"].update(vside)
    rep["validation_proxy"]["fields"], rep["validation_proxy"]["fields_cleared_by_prefilter"] = vfields, vcleared
    vev = _proxy_evasion(raw, vpath)
    rep["validation_proxy_evasion"] = _detection(vev, *_score(cand, vev, workers, log, t))

    # Benign canaries (issue #125): report only, never a gate.
    rep["benign_canaries"] = _canaries(cand, workers, log, t)
    # Score-only probes (probes.py): reports, never gates.
    rep["referer_probes"] = _referer_probes(cand, workers, log, t)
    rep["traversal_probes"] = _traversal_probes(cand, workers, log, t)
    rep["body_probes"] = _body_probes(cand, work, workers, log, t)
    # Benign mass near a threshold, and common Accept values (issue #140): reports, never gates.
    margin = cal["report"].get("tie_margin", 0.02)
    cal_scores = np.array([json.loads(line)["score"] for line in
                           (work / "calibrate" / "scores.jsonl").read_text().splitlines() if line.strip()],
                          dtype=np.float64)
    rep["near_thresholds"] = near_thresholds(cal["report"]["thresholds"], margin,
                                             # A partial request is detected whatever its score: not near.
                                             {"calibration": cal_scores,
                                              "benign_test": b_scores[~(b_detect & (b_scores < t["detect"]))]})
    rep["accept_values"] = _accept_values(cand, workers, log, t, margin)

    quant = ex["report"]["quantisation"]["loss"]
    gates, gaps = _gates(rep, n_benign)
    passed = all(g["result"] == "pass" for g in gates if g["result"] != "not applicable")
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
        "unflagged_attack_requests": a["unflagged_requests"]["requests"],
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
    report = {"thresholds": t, "calibration_ties": _ties(cal["report"]), "sets": rep, "gates": gates, "gaps": gaps,
              "weaknesses": _weaknesses(rep), "evaluation": evaluation,
              "line": sp["report"]["line"], "augment_seed": aug["report"]["seed"]}
    out = fresh_dir(work, "evaluate")
    (out / "report.json").write_text(data.dumps(report), encoding="utf-8")
    (out / "report.md").write_text(markdown(report), encoding="utf-8")
    inputs = {s + "/stage.json": sha256_file(work / s / "stage.json")
              for s in ("split", "augment", "export", "calibrate", "ingest")}
    write_stage(work, "evaluate", manifest, inputs, report)
    return report


def _probe_set(cand, workers, log, t, name, probe, places, values, baseline, missed=False):
    """A set of probe values in several places: per place, blocked and detected, unless the baseline already is.

    probe: ([(value, place, request)], [(place, baseline request)]). With missed, the measured values that
    are not blocked are listed too (for attack probes).
    """
    reqs, bases = probe
    s = Set(name)
    for _value, place, req in reqs:
        s.add(req, "benign", place)
    for place, req in bases:
        s.add(req, "benign", place)
    block, detect = _score(cand, s, workers, log, t)
    n = len(reqs)
    base = {p: (bool(b), bool(d)) for (p, _r), b, d in zip(bases, block[n:], detect[n:])}
    per_place, blocked_values, not_blocked = {}, set(), set()
    for p in places:
        idx = [i for i, (_v, q, _r) in enumerate(reqs) if q == p]
        measured = not any(base[p])
        per_place[p] = {"requests": len(idx), "baseline_blocked": base[p][0], "baseline_detected": base[p][1],
                        "measured": measured,
                        "blocked": int(block[idx].sum()) if measured else None,
                        "detected": int(detect[idx].sum()) if measured else None}
        if measured:
            blocked_values |= {reqs[i][0] for i in idx if block[i]}
            not_blocked |= {reqs[i][0] for i in idx if not block[i]}
    measured = [v for v in per_place.values() if v["measured"]]
    out = {"values": values, "requests": n, "baseline": baseline,
           "measured_requests": sum(v["requests"] for v in measured),
           "blocked": sum(v["blocked"] for v in measured), "detected": sum(v["detected"] for v in measured),
           "per_place": per_place, "blocked_values": sorted(blocked_values)}
    if missed:
        out["not_blocked_values"] = sorted(not_blocked)
    return out


def _canaries(cand, workers, log, t):
    """Benign canaries (issue #125): per place, blocked and detected canaries, unless the baseline already is."""
    return _probe_set(cand, workers, log, t, "benign-canaries", (canaries.requests(), canaries.baselines()),
                      canaries.PLACES, len(canaries.timezones()), canaries.BASELINE)


def _referer_probes(cand, workers, log, t):
    """Referers on invented .com, .org and .net hosts (probes.py): a report, never a gate."""
    return _probe_set(cand, workers, log, t, "referer-probes", probes.referer_probes(), probes.REFERER_PLACES,
                      len(probes.referer_values()), f"no Referer; form value `{probes.REFERER_FORM_BASELINE}`")


def _traversal_probes(cand, workers, log, t):
    """Absolute-path traversal targets (probes.py): attacks, so the values not blocked are listed."""
    return _probe_set(cand, workers, log, t, "traversal-probes", probes.traversal_probes(), probes.TRAVERSAL_PLACES,
                      len(probes.TRAVERSAL_TARGETS), probes.TRAVERSAL_BASELINE, missed=True)


def _body_probes(cand, work, workers, log, t):
    """Payloads inside generated binary files, with clean twins (bodies.py, issue #217): a report, never a gate."""
    path = work / "augment" / bodies.PROBE_FILE
    if not path.is_file():
        return None
    s, probes_ = Set("body-probes"), []
    for rec in records.read_jsonl_gz(path):
        s.add(rec["request"], rec["label"])
        probes_.append(rec["probe"])
    block, _detect = _score(cand, s, workers, log, t) if s.requests else ([], [])
    return bodies.summary(probes_, block)


def _ties(cal):
    """Per threshold, the margin calibrate placed it at (issue #124), and warnings; None for an older calibrate.

    A threshold capped at 1.0 with a reduced margin is a warning, never a gate.
    """
    if "tie_margin" not in cal:
        return None
    th = {sens: {kind: {"threshold": cal["thresholds"][sens][kind], **h["ties"],
                        "at_or_above": h["at_or_above"], "requests": h["requests"]}
                 for kind, h in pair.items()}
          for sens, pair in cal["how"].items()}
    warnings = [f"{sens} {kind}: capped at 1.0, so its margin to the benign score below it is "
                f"{x['margin_below']:.6f}, less than the {cal['tie_margin']} required; a score drift of that size "
                "can carry that benign request across it (issue #124)."
                for sens, pair in th.items() for kind, x in pair.items() if x["margin_reduced"]]
    return {"tie_margin": cal["tie_margin"], "thresholds": th, "warnings": warnings}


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
    allowance = int(GATES["fpr"] * MILLION)
    if n_benign < MILLION:
        decided = b["false_positives_at_block"] > allowance
        gates.append({"gate": "False positive rate at block, benign test set", "threshold": "at most 0.02%",
                      "measured": f"{_fmt(b['false_positive_rate'])} on {n_benign:,} requests",
                      "result": "fail" if decided else "not measured"})
        if decided:
            gaps.append(f"The benign test set holds {n_benign:,} requests ({', '.join(b['sources']) or 'none'}), "
                        f"below the 1,000,000 that spec 10.3 requires, but its {b['false_positives_at_block']:,} "
                        f"false blocks already exceed the {allowance} that 0.02% of a million allows, so no "
                        "larger set can pass: the false positive gate fails.")
        else:
            gaps.append(f"The benign test set holds {n_benign:,} requests ({', '.join(b['sources']) or 'none'}), "
                        f"far below the 1,000,000 that spec 10.3 requires: a false positive rate of 0.02% cannot "
                        f"be measured on it (resolution 1 in {n_benign:,}), so the gate is not measured. "
                        f"{b['false_positives_at_block']} of its requests are blocked"
                        + (" (it would pass at this size)." if fpr_ok else "."))
    else:
        gate("False positive rate at block, benign test set", "at most 0.02%", b["false_positive_rate"], fpr_ok)
    has_attacks = a["requests"] > 0
    gate("Detection at block, all attack classes", "at least 90%", a["detection_at_block"],
         has_attacks and a["detection_at_block"] >= GATES["detection"], has_attacks)
    big = {c: v for c, v in a["per_class"].items() if v["samples"] >= GATES["per_class_min_samples"]}
    worst = min((v["rate"] for v in big.values()), default=None)
    gate("Detection per class with 500 or more samples", "at least 80% each", worst,
         bool(big) and worst >= GATES["per_class"], bool(big))
    for c, w in a["per_class_without_tools"].items():
        for name, v in ((f"Detection, {c}, all requests", a["per_class"].get(c, {"samples": 0, "rate": None})),
                        (f"Detection, {c}, without {', '.join(w['without'])}", w)):
            n = v["samples"]
            enough = n >= GATES["per_class_min_samples"]
            gate(name, "at least 80%", v["rate"], enough and v["rate"] >= GATES["per_class"], enough)
            gates[-1]["measured"] = f"{_fmt(v['rate'])} on {n:,} requests" if n else "no data"
            if has_attacks and not enough:
                gaps.append(f"{name}: {n:,} test requests, fewer than the {GATES['per_class_min_samples']} a per-class "
                            "gate needs, so the gate is not measured (decision 0017).")
    gate("Detection on the evasion subset", "at least 70%", e["detection_at_block"],
         e["requests"] > 0 and e["detection_at_block"] >= GATES["evasion"], e["requests"] > 0)
    frac = _rate(a["fields_cleared_by_prefilter"], a["fields"])
    gate("Attack fields cleared by the prefilter", "at most 0.1%", frac,
         frac is not None and frac <= GATES["prefilter"], a["fields"] > 0)
    gates.append({"gate": "Regression against the previous released model", "threshold": "at most 1 pp worse",
                  "measured": "no previous release", "result": "not applicable"})
    if not has_attacks:
        gaps.append("The test set holds no attack requests: every attack source of the manifest in split test "
                    "is an attack lab recording (issue #22) or a dataset with an unclear licence, and none is "
                    "ingested yet, so detection, per-class detection, evasion and the prefilter gate are not "
                    "measured. "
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
    c = rep.get("benign_canaries")
    if c and c["blocked"]:
        shown = ", ".join(f"`{v}`" for v in c["blocked_values"][:10])
        out.append(f"Benign canaries: {c['blocked']} of {c['measured_requests']} measured requests carrying a time "
                   f"zone name of the tz database are blocked ({len(c['blocked_values'])} of {c['values']} names, "
                   f"for example {shown}; issue #125).")
    if c and c["measured_requests"] < c["requests"]:
        unmeasured = ", ".join(p for p, v in c["per_place"].items() if not v["measured"])
        out.append(f"Benign canaries not measured in: {unmeasured}. The baseline request (time zone "
                   f"`{c['baseline']}`, which the prefilter clears) is already detected or blocked there, so the "
                   "request around the value scores too high (issue #125).")
    u = rep["attack"].get("unseen_headers")
    if u and u["lost_at_block"]:
        names = ", ".join(f"`{h}`" for h in list(u["per_header"])[:3])
        out.append(f"Detection rests on header values training never saw: without the flagged headers whose value "
                   f"no train or validation request holds (most often {names}; body headers kept), "
                   f"{u['lost_at_block']:,} blocked test attack requests are no longer blocked and "
                   f"{u['gained_at_block']:,} become blocked (net {u['net_at_block']:,}), and detection at block "
                   f"goes from {_fmt(rep['attack']['detection_at_block'])} to "
                   f"{_fmt(u['detection_at_block_without'])}. {u['lost_at_block_plain_url_only']:,} of the lost "
                   "rest only on plain-URL values, the shape of a recording's `Referer` rather than of a payload; "
                   "the others may carry the payload in the header.")
    r = rep.get("referer_probes")
    if r and r["blocked"]:
        out.append(f"Referer probes: {r['blocked']} of {r['measured_requests']} measured requests carrying an "
                   f"ordinary referer on an invented .com, .org or .net host are blocked ("
                   + ", ".join(f"`{v}`" for v in r["blocked_values"][:5]) + "); the `referers` hard negatives, "
                   "on reserved domains only, do not transfer to them.")
    tr = rep.get("traversal_probes")
    if tr and tr["measured_requests"] > tr["blocked"]:
        # The targets are not named here: weaknesses go into the model card, and C6 refuses a card holding a
        # local path (`/root/`, `/var/`, ...). report.json and report.md list them.
        out.append(f"Traversal probes: {tr['measured_requests'] - tr['blocked']} of {tr['measured_requests']} "
                   "measured requests carrying an absolute-path traversal target are not blocked "
                   f"({len(tr['not_blocked_values'])} of {tr['values']} targets; the evaluation report lists them).")
    nt = rep.get("near_thresholds")
    if nt and nt["flagged"]:
        by_set = {}
        for f in nt["flagged"]:
            by_set.setdefault((f["set"], f["requests"], f["share"], f["largest_tie"], f["largest_tie_score"]),
                              []).append(f"{f['sensitivity']} {f['kind']}")
        for (name, n, share, tie, score), where in by_set.items():
            out.append(f"Benign scores near a threshold: {n:,} {name.replace('_', ' ')} requests ({_fmt(share)}) "
                       f"score within {nt['margin']} below the {', '.join(where)} threshold"
                       f"{'s' if len(where) > 1 else ''}, {tie:,} of them tied at {score:.6f}; a drift of "
                       f"{nt['margin']} in the scores or the threshold would flag them all (issue #140).")
    av = rep.get("accept_values")
    if av and av["near_detect"]:
        out.append(f"Common Accept values within {av['margin']} of the medium detect threshold or above it: "
                   + ", ".join(f"`{v}` ({av['values'][v]['score']:.4f})" for v in av["near_detect"][:5])
                   + " (issue #140).")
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
    out.append("Hard negatives cover only WebDAV and other XML bodies, opaque tokens, slash-separated identifiers "
               "and folder names as values, referers to script pages, and generated binary uploads "
               f"({sum(hardneg.COUNTS.values()):,} generated requests "
               "of the 500,000 the manifest expects; no prose about SQL or shell, no code in forum posts), and the "
               "benign traffic comes from a few lab applications: false positives on other sites are likely higher "
               "than measured here.")
    return out


# What each evasion transform needs of the application to be an attack at all. No variant was run against a target.
EVASION_WORKS_IF = {
    # Since normaliser version 3 the engine folds fullwidth ASCII too (decision 0021, transforms `undone`), so the
    # model scores these variants as the plain payload; the gate is reported with and without them.
    "fullwidth": "the application folds fullwidth letters to ASCII (NFKC or a best-fit conversion); the engine "
                 "folds them as well (normaliser version 3, decision 0021), so the model scores the plain payload",
    "overlong_utf8": "a decoder of the application accepts invalid UTF-8",
    "html_entities": "the application decodes HTML entities before the value is used",
    "sql_versioned_comments": "the database is MySQL or MariaDB",
}


def _without(e, transform):
    """(requests, detection at block) of an evasion set without one transform; (0, None) when nothing is left."""
    rest = [v for g, v in e["per_group"].items() if g != transform and v["samples"]]
    n = sum(v["samples"] for v in rest)
    return n, sum(v["samples"] * v["rate"] for v in rest) / n if n else None


def _evasion_lines(e):
    """Beside the evasion gate: the rate per transform and without fullwidth, and what the numbers do not say."""
    if not e["requests"]:
        return []
    n, rate = _without(e, "fullwidth")
    lines = ["### The evasion gate, per transform (issue #218)", "",
             "**An evasion variant is not a verified working attack.** It is a recorded or listed payload after one "
             "transform, and none was run against a target. A miss counts only for an application that undoes the "
             "transform, and a hit can be on a variant that could not work. The gate reads the first row.", "",
             "| Variants | Requests | At block | An attack only if |", "| --- | --- | --- | --- |",
             f"| all (the gate) | {e['requests']:,} | {_fmt(e['detection_at_block'])} | |",
             f"| all without `fullwidth` | {n:,} | {_fmt(rate)} | |"]
    lines += [f"| `{g}` | {v['samples']:,} | {_fmt(v['rate'])} | {EVASION_WORKS_IF.get(g, 'not described')} |"
              for g, v in sorted(e["per_group"].items())]
    return lines + [""]


def _upload_lines(a):
    """Decision 0018: the gates are measured with the script uploads out; both numbers, side by side."""
    u, both = a.get("upload"), a.get("uploads_in")
    if not u or both is None:
        return []
    lines = ["### Script uploads (decision 0018)", "",
             f"The gates above are measured with the {u['requests']:,} requests whose only payload is a server-side "
             "script's file name out of the attack set: the engine does not read a multipart file part (spec 3.2), "
             "so the attack, the file's contents, is never in the bytes it scores. They are the `upload` line, "
             "reported and never gated. The current basis keeps them in their classes.", "",
             "| Class | Uploads out (gates): requests | At block | Uploads in: requests | At block |",
             "| --- | --- | --- | --- | --- |",
             f"| all | {a['requests']:,} | {_fmt(a['detection_at_block'])} | {both['requests']:,} | "
             f"{_fmt(both['detection_at_block'])} |"]
    for c in data.CLASSES[1:]:
        o, n = a["per_class"].get(c), both["per_class"].get(c)
        if o or n:
            lines.append(f"| {c} | {o['samples'] if o else 0:,} | {_fmt(o['rate']) if o else 'n/a'} | "
                         f"{n['samples'] if n else 0:,} | {_fmt(n['rate']) if n else 'n/a'} |")
        w, wi = a["per_class_without_tools"].get(c), both["per_class_without_tools"].get(c)
        if w:
            lines.append(f"| {c} without {', '.join(w['without'])} | {w['samples']:,} | {_fmt(w['rate'])} | "
                         f"{wi['samples']:,} | {_fmt(wi['rate'])} |")
    per = ", ".join(f"{c} {v['requests']:,}" for c, v in u["per_class"].items())
    lines += ["", f"Upload line: {u['requests']:,} requests ({per}), {u['blocked']:,} blocked, {u['detected']:,} "
              "detected.", ""]
    return lines


def _cell(text):
    """Text for a Markdown table cell: no pipe, backtick or line break can break the table."""
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ").replace("\r", " ")


def markdown(r):
    t, s = r["thresholds"], r["sets"]
    lines = ["# Evaluation report", "", f"Medium thresholds: detect {t['detect']:.6f}, block {t['block']:.6f}.", "",
             "## Gates (spec 11.3)", "", "| Gate | Threshold | Measured | Result |", "| --- | --- | --- | --- |"]
    lines += [f"| {g['gate']} | {g['threshold']} | {g['measured']} | {g['result']} |" for g in r["gates"]]
    lines += ["", f"Gates passed: **{r['evaluation']['gates_passed']}**", ""]
    lines += _upload_lines(s["attack"])
    lines += _evasion_lines(s["evasion"])
    ties = r.get("calibration_ties")
    if ties:
        lines += ["## Threshold margins (calibrate, issue #124)", "",
                  f"Each threshold sits more than {ties['tie_margin']} above the benign calibration score it was "
                  "fitted above, so a score drift up to the golden-vector tolerance cannot carry benign requests "
                  "across it. A policy tied to the bundle check, not a measured bound. Equal thresholds of "
                  "different sensitivities or kinds are expected: they were fitted above the same benign score "
                  "(for example the top score, when the data cannot resolve the lower rates).", "",
                  "| Sensitivity | Kind | Fitted | Threshold | At top score below fitted | Within margin of fitted | "
                  "Top score below fitted | Margin to it | Calibration requests at or above |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for sens in ("low", "medium", "high"):
            for kind in ("detect", "block"):
                x = ties["thresholds"][sens][kind]
                near = "none" if x["top_below_fitted"] is None else f"{x['top_below_fitted']:.6f}"
                gap = "n/a" if x["margin_below"] is None else f"{x['margin_below']:.6f}"
                lines.append(f"| {sens} | {kind} | {x['fitted']:.6f} | {x['threshold']:.6f} | {x['top_below_fitted_count']} "
                             f"| {x['within_margin_of_fitted']} | {near} | {gap} | {x['at_or_above']} of "
                             f"{x['requests']:,} |")
        same = collections.defaultdict(list)
        for sens in ("low", "medium", "high"):
            for kind in ("detect", "block"):
                same[ties["thresholds"][sens][kind]["threshold"]].append(f"{sens} {kind}")
        groups = [names for names in same.values() if len(names) > 1]
        if groups:
            lines += ["", "Equal thresholds: " + "; ".join(" = ".join(g) for g in groups) + "."]
        lines += [""] + [f"**Warning:** {w}" for w in ties.get("warnings", [])] + ([""] if ties.get("warnings") else [])
    lines += ["## Gaps", ""]
    lines += [f"- {g}" for g in r["gaps"]]
    b = s["benign"]
    lines += ["", "## Benign test set", "",
              f"{b['requests']:,} requests ({', '.join(b['sources'])}): {b['false_positives_at_block']} at or above "
              f"block ({_fmt(b['false_positive_rate'])}), {b['false_positives_at_detect']} at or above detect "
              f"({_fmt(b['false_positive_rate_at_detect'])}).", "",
              "| Source | Requests | At or above block | At or above detect |", "| --- | --- | --- | --- |"]
    lines += [f"| {k} | {v['requests']:,} | {v['false_positives_at_block']} ({_fmt(v['false_positive_rate'])}) | "
              f"{v['false_positives_at_detect']} ({_fmt(v['false_positive_rate_at_detect'])}) |"
              for k, v in b["per_source"].items()]
    for name, title in (("attack", "Attack test set"), ("evasion", "Evasion subset"),
                        ("validation_proxy", "Validation proxy (information only)"),
                        ("validation_proxy_evasion", "Validation proxy evasion (information only)")):
        d = s[name]
        lines += ["", f"## {title}", "", f"{d['requests']:,} requests: {_fmt(d['detection_at_block'])} at block, "
                  f"{_fmt(d['detection_at_detect'])} at detect."]
        k = d.get("attack_fields") if name == "attack" else None
        if k:
            lines += ["", "Recorded requests with a known attack field (prefilter gate, evasion subset; issue #218): "
                      + "; ".join(f"`{t}` {v['found']:,} of {v['requests']:,}" for t, v in sorted(k.items())) + "."]
        u = d.get("unflagged_requests")
        if u and u["requests"]:
            per = ", ".join(f"{k} {v}" for k, v in sorted(u["per_tool"].items()))
            src = ", ".join(f"{k} {v}" for k, v in sorted(u["per_source"].items()))
            lines += ["", f"Left out: {u['requests']:,} attack requests with no prefilter-flagged field "
                      f"(issue #110), per source: {src}; per tool: {per}."]
        why = {"payload_free": "payload-free requests (issues #153, #157: no field value holds anything a payload "
                               "needs)",
               "uninspected": "requests with no payload in an inspected field (issues #153, #157: a file upload, an "
                              "`.svg` or an opaque SAML message, a part the MVP does not inspect)"}
        for reason, per_class in (d.get("set_aside") or {}).items():
            for c, f in per_class.items():
                per = ", ".join(f"{k} {v['requests']} ({v['blocked']} blocked, {v['detected']} detected)"
                                for k, v in f["per_tool"].items())
                lines += ["", f"Set aside, {c}: {f['requests']:,} {why[reason]}, per tool: {per}."]
        up = d.get("upload")
        if up and up["requests"]:
            per = ", ".join(f"{k} {v['requests']} ({v['blocked']} blocked, {v['detected']} detected)"
                            for k, v in up["per_tool"].items())
            lines += ["", f"Upload (decision 0018, reported only, never a gate): {up['requests']:,} requests whose "
                      f"only payload is a script's file name, {up['blocked']:,} blocked, {up['detected']:,} detected; "
                      f"per tool: {per}."]
        rc = d.get("recon")
        if rc and rc["requests"]:
            per = ", ".join(f"{k} {v['requests']} ({v['blocked']} blocked, {v['detected']} detected)"
                            for k, v in rc["per_tool"].items())
            lines += ["", f"Recon (reported only, never a gate): {rc['requests']:,} scanner requests with no payload, "
                      f"{rc['blocked']:,} blocked, {rc['detected']:,} detected; per tool: {per}."]
        if d.get("relabelled_requests"):
            moved = ", ".join(f"{k} {v}" for k, v in d["relabelled_requests"].items())
            lines += ["", f"Relabelled by their nuclei template (issue #157): {moved}."]
        both = d.get("both_bases")
        if both:
            cur, new = both["current"], both["per_template"]
            lines += ["", "Both bases (issue #157): the gates use the per-template basis.", "",
                      "| Class | Current: requests | Current: at block | Per template: requests | "
                      "Per template: at block |", "| --- | --- | --- | --- | --- |"]
            lines += [f"| all | {cur['requests']:,} | {_fmt(cur['detection_at_block'])} | {new['requests']:,} | "
                      f"{_fmt(new['detection_at_block'])} |"]
            for c in data.CLASSES[1:]:
                o, n = cur["per_class"].get(c), new["per_class"].get(c)
                if o or n:
                    lines.append(f"| {c} | {o['samples'] if o else 0:,} | {_fmt(o['rate']) if o else 'n/a'} | "
                                 f"{n['samples'] if n else 0:,} | {_fmt(n['rate']) if n else 'n/a'} |")
        if d["per_class"]:
            lines += ["", "| Class | Requests | Detection at block |", "| --- | --- | --- |"]
            lines += [f"| {c} | {v['samples']} | {_fmt(v['rate'])} |" for c, v in d["per_class"].items()]
        if d["per_group"]:
            lines += ["", "| Placement or transform | Requests | Detection at block |", "| --- | --- | --- |"]
            lines += [f"| {g} | {v['samples']} | {_fmt(v['rate'])} |" for g, v in d["per_group"].items()]
        if d.get("per_tool_and_class"):
            lines += ["", "| Tool / class (recorded) | Requests | Detection at block |", "| --- | --- | --- |"]
            lines += [f"| {g} | {v['samples']} | {_fmt(v['rate'])} |" for g, v in d["per_tool_and_class"].items()]
    u = s["attack"].get("unseen_headers")
    if u:
        lines += ["", "## Header values training never saw (shortcut report, not a gate)", "",
                  f"{u['requests']:,} recorded attack test requests carry a flagged header whose value no train or "
                  "validation request holds. They are replayed without those headers; `Content-Type` and "
                  f"`Content-Encoding` are kept, because the body is parsed by them "
                  f"({u['body_header_kept_requests']:,} requests had an unseen one). A header that carries the "
                  "payload counts here too.", "",
                  "| | With the headers | Without | Lost (gross) | Gained (gross) | Net | Detection without |",
                  "| --- | --- | --- | --- | --- | --- | --- |",
                  f"| At block | {u['blocked']:,} | {u['blocked_without']:,} | {u['lost_at_block']:,} | "
                  f"{u['gained_at_block']:,} | {u['net_at_block']:,} | {_fmt(u['detection_at_block_without'])} |",
                  f"| At detect | {u['detected']:,} | {u['detected_without']:,} | {u['lost_at_detect']:,} | "
                  f"{u['gained_at_detect']:,} | {u['net_at_detect']:,} | {_fmt(u['detection_at_detect_without'])} |",
                  "", f"Lost at block on plain-URL values only: {u['lost_at_block_plain_url_only']:,}."]
        if u["per_header"]:
            lines += ["", "| Header | Requests |", "| --- | --- |"]
            lines += [f"| {_cell(h)} | {k:,} |" for h, k in u["per_header"].items()]
            lines += ["", "| Header | Value or shape | Requests |", "| --- | --- | --- |"]
            for x in u["values"]:
                shown = _cell(x["value"]) if "value" in x else (
                    f"{x['shape']['kind']}, {x['shape']['length']} bytes"
                    + (", names a lab host" if x["shape"]["lab_host"] else ""))
                lines.append(f"| {_cell(x['header'])} | {shown} | {x['requests']:,} |")
        if u["per_tool_and_class"]:
            lines += ["", "| Tool / class | Lost at block | Gained at block | Lost at detect | Gained at detect |",
                      "| --- | --- | --- | --- | --- |"]
            lines += [f"| {k} | {v['lost_at_block']} | {v['gained_at_block']} | {v['lost_at_detect']} | "
                      f"{v['gained_at_detect']} |" for k, v in u["per_tool_and_class"].items()]
    c = s.get("benign_canaries")
    if c:
        lines += ["", "## Benign canaries (issue #125, not a gate)", "",
                  f"{c['values']} time zone names of the tz database, {c['requests']} requests, "
                  f"{c['measured_requests']} measured: {c['blocked']} at or above block, {c['detected']} at or above "
                  f"detect. A place is not measured when its baseline (time zone `{c['baseline']}`) is already "
                  "detected or blocked.", "",
                  "| Place | Requests | Baseline | At or above block | At or above detect |",
                  "| --- | --- | --- | --- | --- |"]
        for p, v in c["per_place"].items():
            base = "blocked" if v["baseline_blocked"] else ("detected" if v["baseline_detected"] else "passes")
            got = (f"{v['blocked']} | {v['detected']}" if v["measured"] else "not measured | not measured")
            lines.append(f"| {p} | {v['requests']} | {base} | {got} |")
        if c["blocked_values"]:
            lines += ["", "Blocked: " + ", ".join(f"`{v}`" for v in c["blocked_values"]) + "."]
    for name, tables in (s.get("body_probes") or {}).items():
        lines += ["", f"## Attacks in binary bodies, {name} payloads (issue #217, not a gate)", "",
                  "Payloads training does not hold, inside generated files, and clean files with harmless text in the "
                  "same places. Blocks of clean files are false positives. The engine scores a body of up to 1,600 "
                  "bytes whole and only about 1.5 KB at the two ends of a longer one, and never the content of a "
                  "file part: the `middle` and `file part` rows are missed whatever the model does.", "",
                  "| | Attacks | Blocked | Clean files | Blocked |", "| --- | --- | --- | --- | --- |"]
        for table in ("all", "class", "size and place", "payload offset", "how"):
            for k, v in sorted(tables.get(table, {}).items()):
                lines.append(f"| {k} | {v['attacks']} | {_fmt(_rate(v['blocked'], v['attacks']))} | {v['clean']} | "
                             f"{_fmt(_rate(v['clean_blocked'], v['clean']))} |")
    for key, title, note in (
            ("referer_probes", "Referer probes (not a gate)",
             "ordinary referers to script and index pages on invented .com, .org and .net hosts, in a `Referer` "
             "header and a form field; benign, so every block is a false positive."),
            ("traversal_probes", "Absolute-path traversal probes (not a gate)",
             "absolute-path traversal targets in a form field, a query parameter and a JSON body; attacks, so "
             "every request not blocked is a miss.")):
        pr = s.get(key)
        if not pr:
            continue
        lines += ["", f"## {title}", "",
                  f"{pr['values']} values, {pr['requests']} requests, {pr['measured_requests']} measured: "
                  f"{pr['blocked']} at or above block, {pr['detected']} at or above detect. The probes: {note}", "",
                  "| Place | Requests | Baseline | At or above block | At or above detect |",
                  "| --- | --- | --- | --- | --- |"]
        for p, v in pr["per_place"].items():
            base = "blocked" if v["baseline_blocked"] else ("detected" if v["baseline_detected"] else "passes")
            got = (f"{v['blocked']} | {v['detected']}" if v["measured"] else "not measured | not measured")
            lines.append(f"| {p} | {v['requests']} | {base} | {got} |")
        listed = pr.get("not_blocked_values", pr["blocked_values"])
        if listed:
            lines += ["", ("Not blocked: " if "not_blocked_values" in pr else "Blocked: ")
                      + ", ".join(f"`{_cell(v)}`" for v in listed) + "."]
    nt = s.get("near_thresholds")
    if nt:
        names = ("calibration", "benign_test")
        lines += ["", "## Benign scores near a threshold (issue #140, not a gate)", "",
                  f"Benign requests scoring within {nt['margin']} below each threshold, the largest exact tie "
                  f"among them, and whether a set has at least {_fmt(nt['share'])} of its requests there.", "",
                  "| Threshold | Value | Calibration requests | Largest tie | Benign test requests | Largest tie |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for key, e in nt["thresholds"].items():
            cells = []
            for n in names:
                x = e[n]
                cells += [f"{x['requests']:,} ({_fmt(x['share'])})",
                          f"{x['largest_tie']:,} at {x['largest_tie_score']:.6f}" if x["largest_tie"] else "none"]
            lines.append(f"| {key} | {e['threshold']:.6f} | " + " | ".join(cells) + " |")
    av = s.get("accept_values")
    if av:
        lines += ["", "## Common Accept values (issue #140, not a gate)", "",
                  f"Each value in the `Accept` header of a plain request; the baseline without one scores "
                  f"{av['baseline_score']:.6f}. Benign, so every block is a false positive.", "",
                  "| Value | Score | At or above block | At or above detect |", "| --- | --- | --- | --- |"]
        for v, x in av["values"].items():
            lines.append(f"| `{_cell(v)}` | {x['score']:.6f} | {'yes' if x['blocked'] else 'no'} "
                         f"| {'yes' if x['detected'] else 'no'} |")
    lines += ["", "## Known weaknesses", ""] + [f"- {w}" for w in r["weaknesses"]] + [""]
    return "\n".join(lines)
