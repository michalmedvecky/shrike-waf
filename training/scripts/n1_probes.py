#!/usr/bin/env python3
"""Probe sets 1 and 2 of arm N1 (dev-docs/ml/field-aware-input.md, "Measurement plan"). Not a pipeline stage.

Usage (from training/, with the training virtual environment and shrike_core on PYTHONPATH):

    python -I scripts/n1_probes.py build WORK OUT_DIR
    python -I scripts/n1_probes.py score OUT_DIR BUNDLE.swm SCORES.jsonl [--workers N]
    python -I scripts/n1_probes.py identity WORK_FORMAT_1 WORK_FORMAT_2

`build` reads the test split and the ingest requests of WORK, a finished
run, and writes OUT_DIR/probe-2.jsonl.gz, OUT_DIR/probe-1.jsonl.gz and
OUT_DIR/report.json. Each probe file holds every probe request twice, as
`original` and as `renamed` (renaming.rename), with the fields renamed.

- Probe set 2: the scored group's requests (recorded test attack requests
  labelled cmdi per template, commix and script uploads left out, the
  payload as syntax in a scored value) whose payload is in a named
  `query`, `form`, `json` or `multipart` value whose name field does not
  itself carry it. Every such field is renamed, with the neutral pools.
- Probe set 1: benign test requests, one field each: of kind `query`,
  `form` or `json`, passed by the prefilter, the 2,000 with the lowest
  sha256 of "record id/field index" that the rule can rename, with the 12
  attack names.

Requests the rule does not rename are counted in the report by reason.
`score` replays one probe directory through the engine with one bundle
(`ml-replay`, thresholds at 1, so each score is the request's highest
field score) and writes one line per request: id, variant, score,
partial. Thresholds and criteria are applied by the analysis, per run.

`identity` is the check the note runs before any training: the split
files, augment's test evasion set and its body probes of a format 2 run
hold the same records as those of the format 1 run of the same data, byte
for byte once the row references (`windows`, which point into each run's
own token table) are left out; the body probes, which have none, are
compared whole. It prints the files that differ and exits 1 if any does.
"""

import argparse
import base64
import collections
import gzip
import hashlib
import itertools
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from shrike_training import labels, records, renaming, replay, split  # noqa: E402

PROBE_KINDS = ("query", "form", "json", "multipart")
PROBE_1_KINDS = ("query", "form", "json")
PROBE_1_SIZE = 2000


def category(rec):
    """What carries a test attack's payload (the design note's problem table); the scored group is
    "syntax in a scored value"."""
    pay, name = [], None
    for f in rec["fields"]:
        if labels.payload(f, name):
            pay.append(f)
        name = records.get_bytes(f, "decoded") if f["kind"].endswith("_name") else None

    def needs_name(f):
        v = records.get_bytes(f, "decoded")
        return (f["kind"].endswith("_name") and labels.PAYLOAD_NAME.search(v)) or not labels.payload(f, None)

    def encoded_only(f):
        v = records.get_bytes(f, "decoded")
        return labels._encoded_payload(v) and not labels._decoded_payload(v)

    if all(needs_name(f) for f in pay):
        return "parameter name carries it"
    rest = [f for f in pay if not needs_name(f)]
    if all(encoded_only(f) for f in rest):
        return "only base64/tilde-hex encoded"
    if all(f["windows"][1] == 0 for f in rest):
        return "cleared by the prefilter"
    return "syntax in a scored value"


def scored_group(rec):
    """True for a record of the scored group of the design note."""
    if rec["label"] == "benign" or rec.get("payload_fields") is not None or split.unflagged(rec):
        return False
    tool = split.tool_of(rec)
    label, why = labels.evaluation_label(rec, tool)
    if why or label != "cmdi" or tool == "commix" or labels.script_upload(rec, tool):
        return False
    return category(rec) == "syntax in a scored value"


def probe_2_targets(rec):
    """The fields probe set 2 renames: scored, payload-carrying named query, form, json or multipart values
    whose name field does not carry the payload."""
    fields = [(f["kind"], records.get_bytes(f, "name")) for f in rec["fields"]]
    out, name = [], None
    for i, f in enumerate(rec["fields"]):
        if (f["kind"] in PROBE_KINDS and f["windows"][1] and records.get_bytes(f, "name")
                and labels.payload(f, name)):
            j = renaming.name_field(fields, i)
            if j is not None and not labels.payload(rec["fields"][j], None):
                out.append(i)
        name = records.get_bytes(f, "decoded") if f["kind"].endswith("_name") else None
    return out


def _same_fields(rec, parts, core):
    got, _partial = core.normalise(*parts)
    return [(k, n, d) for k, n, _r, d in got] == [
        (f["kind"], records.get_bytes(f, "name"), records.get_bytes(f, "decoded")) for f in rec["fields"]]


def _probe(rec, req, parts, targets, candidates, core, counts):
    """The two lines of one probe request, or [] with the reason counted."""
    if not _same_fields(rec, parts, core):
        counts["fields differ from the record"] += 1
        return []
    try:
        new, done = renaming.rename(parts, targets, candidates, rec["id"], core)
    except renaming.Skip as e:
        counts[str(e)] += 1
        return []
    renamed = [[i, base64.b64encode(old).decode(), base64.b64encode(n).decode()] for i, old, n in done]
    base = {"id": rec["id"], "label": rec["label"], "source": rec["source"], "renamed": renamed}
    return [base | {"variant": "original", "request": req},
            base | {"variant": "renamed", "request": replay.as_request(*new)}]


def build(work, out, core):
    raw = replay.Raw(work)
    test = work / "split" / "test.jsonl.gz"
    report = {"probe_2": {"requests": 0, "fields": 0, "skipped": collections.Counter()},
              "probe_1": {"eligible_fields": 0, "requests": 0, "skipped": collections.Counter()}}
    p2 = []
    eligible = []
    for rec in records.read_jsonl_gz(test):
        if rec.get("payload_fields") is not None:
            continue
        if rec["label"] == "benign":
            for i, f in enumerate(rec["fields"]):
                if f["kind"] in PROBE_1_KINDS and f["windows"][1]:
                    eligible.append((hashlib.sha256(f"{rec['id']}/{i}".encode()).hexdigest(), rec["id"], i))
            continue
        if not scored_group(rec):
            continue
        targets = probe_2_targets(rec)
        if not targets:
            continue
        req = raw.request(rec)
        lines = _probe(rec, req, records.request_parts({"request": req}), targets,
                       lambda kind: renaming.NEUTRAL[kind], core, report["probe_2"]["skipped"])
        if lines:
            report["probe_2"]["requests"] += 1
            report["probe_2"]["fields"] += len(targets)
        p2 += lines
    records.write_jsonl_gz(out / "probe-2.jsonl.gz", p2)

    report["probe_1"]["eligible_fields"] = len(eligible)
    eligible.sort()
    wanted = {}
    for _h, rid, i in eligible:
        wanted.setdefault(rid, []).append(i)
    benign = {rec["id"]: rec for rec in records.read_jsonl_gz(test) if rec["id"] in wanted}
    p1 = []
    for _h, rid, i in eligible:
        if report["probe_1"]["requests"] == PROBE_1_SIZE:
            break
        rec = benign[rid]
        req = raw.request(rec)
        lines = _probe(rec, req, records.request_parts({"request": req}), [i],
                       lambda _kind: renaming.PROBE_1_NAMES, core, report["probe_1"]["skipped"])
        if lines:
            report["probe_1"]["requests"] += 1
            for line in lines:
                line["id"] = f"{rid}#{i}"
        p1 += lines
    records.write_jsonl_gz(out / "probe-1.jsonl.gz", p1)
    for k in ("probe_1", "probe_2"):
        report[k]["skipped"] = dict(sorted(report[k]["skipped"].items()))
    (out / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return report


def score(directory, bundle, out_path, workers=None):
    with gzip.open(out_path, "wt", encoding="utf-8") if str(out_path).endswith(".gz") else open(
            out_path, "w", encoding="utf-8") as out:
        for name in ("probe-2.jsonl.gz", "probe-1.jsonl.gz"):
            lines = list(records.read_jsonl_gz(directory / name))
            got = replay.score(bundle, [line["request"] for line in lines], workers)
            for line, g in zip(lines, got):
                out.write(json.dumps({"probe": name.split(".")[0], "id": line["id"], "variant": line["variant"],
                                      "score": g["score"], "partial": g.get("partial")}, sort_keys=True) + "\n")


IDENTITY_FILES = ("split/train.jsonl.gz", "split/validation.jsonl.gz", "split/test.jsonl.gz",
                  "augment/test-evasion.jsonl.gz")


def _without_windows(rec):
    """The record without its row references: each field's `windows` is [start, count], and only `start` (a row of
    the run's own token table) differs by construction. The counts and the record's `windows` total must match."""
    for f in rec["fields"]:
        if "windows" in f:
            f["windows"] = f["windows"][1]
    return json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def identity(work_1, work_2):
    """The files of the note's byte-identity list that differ between two runs (empty: none)."""
    differ = []
    for rel in IDENTITY_FILES:
        a = (_without_windows(r) for r in records.read_jsonl_gz(work_1 / rel))
        b = (_without_windows(r) for r in records.read_jsonl_gz(work_2 / rel))
        if any(x != y for x, y in itertools.zip_longest(a, b, fillvalue=None)):
            differ.append(rel)
    rel = "augment/body-probes.jsonl.gz"
    if (work_1 / rel).read_bytes() != (work_2 / rel).read_bytes():
        differ.append(rel)
    return differ


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("work", type=pathlib.Path)
    b.add_argument("out", type=pathlib.Path)
    s = sub.add_parser("score")
    s.add_argument("probes", type=pathlib.Path)
    s.add_argument("bundle", type=pathlib.Path)
    s.add_argument("scores", type=pathlib.Path)
    s.add_argument("--workers", type=int)
    i = sub.add_parser("identity")
    i.add_argument("work_1", type=pathlib.Path)
    i.add_argument("work_2", type=pathlib.Path)
    args = p.parse_args(argv)
    if args.command == "identity":
        differ = identity(args.work_1, args.work_2)
        print("identical" if not differ else "differ: " + ", ".join(differ))
        return 1 if differ else 0
    if args.command == "build":
        import shrike_core

        args.out.mkdir(parents=True, exist_ok=True)
        rep = build(args.work, args.out, shrike_core)
        print(json.dumps({k: {"requests": v["requests"], "skipped": v["skipped"]} for k, v in rep.items()}))
    else:
        score(args.probes, args.bundle, args.scores, args.workers)
    return 0


if __name__ == "__main__":
    sys.exit(main())
