#!/usr/bin/env python3
"""Writes the P4 request set of spec 11.4 from a finished pipeline run.

Usage (from the repository root, with the training virtual environment):
    python3 -I training/scripts/bench_set.py WORK OUT.jsonl [--split test] [--label benign]

P4 replays "a sample of the benign test set" (spec 11.4). The split files
hold extracted records (fields and windows), not requests, so the requests
come from the ingest output by record id: each record of WORK/split/<split>
with the label is looked up in WORK/ingest/<source>.jsonl.gz, and its
`request` object (C3/C7 byte convention, the `ml-replay` input) is written
to OUT.jsonl, one per line, in split order. Records without a request
(payload-list values) are skipped; a record whose request is missing from
ingest is an error.

It prints a JSON summary to standard output: requests written, scored
fields (fields with windows, as `extract` cut them) and their distinct
(kind, decoded value) pairs, which bound what the engine's score cache can
answer, and the longest P4 run that is one pass over the set at
--rate (dev-docs/bench.md, "The P4 request set"). Read-only: nothing is
written to WORK. Not a pipeline stage; the set never leaves the operator's
infrastructure with the bundles it measures.
"""

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from shrike_training import records  # noqa: E402


def build(work, out, split="test", label="benign", rate=5000):
    """Writes the set; returns the summary."""
    work = pathlib.Path(work)
    chosen = [r for r in records.read_jsonl_gz(work / "split" / f"{split}.jsonl.gz") if r["label"] == label]
    requests = {}
    for source in sorted({r["source"] for r in chosen}):
        wanted = {r["id"] for r in chosen if r["source"] == source}
        for rec in records.read_jsonl_gz(work / "ingest" / f"{source}.jsonl.gz"):
            if rec["id"] in wanted and "request" in rec:
                requests[rec["id"]] = rec["request"]
    written = scored = 0
    distinct = set()
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for r in chosen:
            if r.get("payload_fields") is not None:
                continue  # a payload-list value, not a request
            if r["id"] not in requests:
                raise SystemExit(f"bench_set: {r['id']}: no ingest request with this id in {work / 'ingest'}")
            f.write(json.dumps(requests[r["id"]], sort_keys=True, ensure_ascii=False) + "\n")
            written += 1
            for field in r["fields"]:
                if field["windows"][1] > 0:
                    scored += 1
                    distinct.add((field["kind"], records.get_bytes(field, "decoded")))
    return {
        "split": split,
        "label": label,
        "requests": written,
        "scored_fields": scored,
        "distinct_scored_values": len(distinct),
        "rate": rate,
        "one_pass_seconds": written / rate,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description="Writes the P4 request set from a pipeline run (spec 11.4).")
    p.add_argument("work", help="the pipeline's work directory (ingest and split finished)")
    p.add_argument("out", help="the request set to write, JSON Lines")
    p.add_argument("--split", default="test", choices=["train", "validation", "test"])
    p.add_argument("--label", default="benign")
    p.add_argument("--rate", type=int, default=5000, help="P4's rate, for the one-pass duration")
    a = p.parse_args(argv)
    print(json.dumps(build(a.work, a.out, a.split, a.label, a.rate), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
