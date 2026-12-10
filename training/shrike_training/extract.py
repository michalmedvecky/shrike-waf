"""Stage extract: common records to normalised fields, deduplicated.

Requests go through the Rust normaliser (`shrike_core.normalise`, contract
C5), never a Python parser, so training sees exactly the fields the daemon
inspects (spec 10.1). A value record becomes one field of its location,
decoded by `shrike_core.decode`; a value without a location is treated as
a query parameter value, the most common place for an attack payload.

The stage stops at normalised fields. Prefilter and windowing (spec 9.1
steps 2 and 4) must come from shrike-core too, and they are not there yet
(issue #88). They are not written in Python here, because a
second implementation is exactly the drift spec 10.1 forbids.

Duplicates within a source are dropped, keeping the first record
(dedup.key); duplicates across sources are resolved by split.
"""

import shrike_core

from . import dedup, records
from .ingest import refusal
from .stage import fresh_dir, read_stage, sha256_file, write_stage

DEFAULT_LOCATION = "query"
GAP = (
    "stops at normalised fields: prefilter and windowing (spec 9.1 steps 2 and 4) "
    "are not in shrike-core yet (issue #88)"
)


def fields_of(rec):
    """(fields, partial_parse) of a common record; fields are (kind, name, decoded)."""
    if "request" in rec:
        method, target, headers, body, state = records.request_parts(rec)
        fields, partial = shrike_core.normalise(method, target, headers, body, state)
        return [(k, n, d) for k, n, _raw, d in fields], partial
    kind = rec["value"]["location"] or DEFAULT_LOCATION
    return [(kind, b"", shrike_core.decode(kind, records.get_bytes(rec["value"], "bytes")))], False


def _extract(path, rep):
    first_label = {}
    for rec in records.read_jsonl_gz(path):
        rep["records"] += 1
        fields, partial = fields_of(rec)
        k = dedup.key(fields)
        if k in first_label:
            rep["duplicates"] += 1
            if first_label[k] != rec["label"]:
                rep["label_conflicts"] += 1
            continue
        first_label[k] = rec["label"]
        rep["written"] += 1
        rep["partial_parse"] += partial
        rep["fields"] += len(fields)
        yield {
            "id": rec["id"],
            "source": rec["source"],
            "licence": rec["licence"],
            "label": rec["label"],
            "group": rec["group"],
            "partial_parse": partial,
            "dedup_key": k,
            "fields": [records.put_bytes(records.put_bytes({"kind": kd}, "name", n), "decoded", d) for kd, n, d in fields],
        }


def run(manifest, work):
    ing = read_stage(work, "ingest", manifest)
    out = fresh_dir(work, "extract")
    report = {"normaliser_version": shrike_core.NORMALISER_VERSION, "gap": GAP, "sources": {}}
    for name in sorted(ing["report"]["sources"]):
        why = refusal(manifest.source(name))
        if why:
            raise records.RecordError(f"ingest output holds source {name}, which is not read: {why}")
        rep = dict.fromkeys(("records", "written", "duplicates", "label_conflicts", "partial_parse", "fields"), 0)
        records.write_jsonl_gz(out / f"{name}.jsonl.gz", _extract(work / "ingest" / f"{name}.jsonl.gz", rep))
        report["sources"][name] = rep
    inputs = {"ingest/stage.json": sha256_file(work / "ingest" / "stage.json")}
    return write_stage(work, "extract", manifest, inputs, report)
