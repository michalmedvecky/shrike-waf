"""Selects a capped, deduplicated part of a request record file for a transfer set (#296, section 3).

1. Each request's dedup key (dedup.key over the Rust normaliser's fields,
   as the extract stage computes it). Within the file the first record of a
   key is kept.
2. A record whose key is in the reference work's split (train, validation
   or test) is dropped, so nothing of V3's data or test set comes back.
   The keys match only with the shrike_core that wrote the reference's
   (its extract stage's normaliser version and module build), so another
   one is refused (transfer_split.reference_normaliser).
3. Of the rest, at most CAP records are kept: those with the lowest
   SHA-256 of SALT followed by the key. The rule is fixed before the file
   exists, so nothing is chosen by looking at it.

The output keeps the input's order. Its report gives the counts and the
SHA-256 of input and output; it holds no request content.

Usage (needs shrike_core, so on the training host):

    python training/scripts/transfer_select.py IN.jsonl.gz REFERENCE_WORK OUT.jsonl.gz REPORT.json \\
        [--cap 100000] [--salt d2-20261230]
"""

import argparse
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from shrike_training import dedup, extract, records  # noqa: E402
from transfer_split import reference_normaliser  # noqa: E402
from shrike_training.stage import sha256_file  # noqa: E402

SPLITS = ("train", "validation", "test")


def reference_keys(work):
    keys = set()
    for s in SPLITS:
        keys |= {r["dedup_key"] for r in records.read_jsonl_gz(pathlib.Path(work) / "split" / f"{s}.jsonl.gz")}
    return keys


def select(inp, work, out, report, cap=100_000, salt="d2-20261230"):
    normaliser = reference_normaliser(work)
    ref = reference_keys(work)
    seen, ranked = set(), []
    rep = {"input": str(inp), "input_sha256": sha256_file(pathlib.Path(inp)), "reference": str(work),
           "normaliser": normaliser,
           "cap": cap, "salt": salt, "records": 0, "duplicates": 0, "in_reference": 0}
    for i, rec in enumerate(records.read_jsonl_gz(pathlib.Path(inp))):
        rep["records"] += 1
        fields, _partial, _payload = extract.fields_of(rec)
        k = dedup.key(fields)
        if k in seen:
            rep["duplicates"] += 1
            continue
        seen.add(k)
        if k in ref:
            rep["in_reference"] += 1
            continue
        ranked.append((hashlib.sha256((salt + k).encode()).hexdigest(), i))
    rep["candidates"] = len(ranked)
    keep = {i for _h, i in sorted(ranked)[:cap]}
    rep["written"] = records.write_jsonl_gz(
        pathlib.Path(out), (rec for i, rec in enumerate(records.read_jsonl_gz(pathlib.Path(inp))) if i in keep))
    rep["output"] = str(out)
    rep["output_sha256"] = sha256_file(pathlib.Path(out))
    pathlib.Path(report).write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
    return rep


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("inp")
    ap.add_argument("work")
    ap.add_argument("out")
    ap.add_argument("report")
    ap.add_argument("--cap", type=int, default=100_000)
    ap.add_argument("--salt", default="d2-20261230")
    a = ap.parse_args()
    print(json.dumps(select(a.inp, a.work, a.out, a.report, a.cap, a.salt), indent=1))


if __name__ == "__main__":
    main()
