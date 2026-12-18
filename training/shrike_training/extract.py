"""Stage extract: common records to normalised fields and token windows, deduplicated.

Requests go through the Rust normaliser (`shrike_core.normalise`, contract
C5), never a Python parser, so training sees exactly the fields the daemon
inspects (spec 10.1). A value record becomes one field of its location,
decoded by `shrike_core.decode`; a value without a location is treated as
a query parameter value, the most common place for an attack payload.

Each field then goes through the prefilter and the windowing of spec 9.1
steps 2 and 4 with `shrike_core.tokens`, the engine's own code (issue
#88); its token sequences go to the token table beside the records file
(windows.py). Neither is written in Python, because a second
implementation is exactly the drift spec 10.1 forbids. The stage report
records the shrike_core versions, so later stages refuse a rebuilt module
that would normalise or window differently.

Duplicates within a source are dropped, keeping the first record
(dedup.key); duplicates across sources are resolved by split.
"""

import shrike_core

from . import dedup, records
from .ingest import refusal
from .stage import fresh_dir, read_stage, sha256_file, write_stage
from .windows import TokenTable, prefilter_version, table_path, versions

DEFAULT_LOCATION = "query"


def fields_of(rec):
    """(fields, partial_parse, payload_fields) of a common record; fields are (kind, name, decoded).

    payload_fields lists the indices of the fields that carry the record's
    label: the one field of a value record; for a request, the one field its
    `payload` names (kind and name), or None when it names none: the label
    then belongs to the request as a whole (training/README.md, "Record formats").
    """
    if "request" in rec:
        method, target, headers, body, state = records.request_parts(rec)
        fields, partial = shrike_core.normalise(method, target, headers, body, state)
        fields = [(k, n, d) for k, n, _raw, d in fields]
        where = rec.get("payload")
        if where is None:
            return fields, partial, None
        hits = [i for i, (k, n, _d) in enumerate(fields) if k == where["kind"] and n == where["name"].encode()]
        if len(hits) != 1:
            raise records.RecordError(f"record {rec['id']}: its payload field {where['kind']} "
                                      f"{where['name']!r} is not exactly one field of the request")
        return fields, partial, hits
    kind = rec["value"]["location"] or DEFAULT_LOCATION
    return [(kind, b"", shrike_core.decode(kind, records.get_bytes(rec["value"], "bytes")))], False, [0]


def extracted(rec, fields, partial, payload, table, key=None):
    """The extracted record of a common record's fields, its windows written to table."""
    entries, total = table.fields(fields)
    out = {
        "id": rec["id"],
        "source": rec["source"],
        "licence": rec["licence"],
        "label": rec["label"],
        "group": rec["group"],
        "partial_parse": partial,
        "dedup_key": key or dedup.key(fields),
        "fields": entries,
        "payload_fields": payload,
        "windows": total,
    }
    if rec.get("payload", {}).get("offset"):
        out["payload_offset"] = rec["payload"]["offset"]  # where the payload starts in its field (a path prefix)
    return out


def _extract(path, rep, table):
    first_label = {}
    for rec in records.read_jsonl_gz(path):
        rep["records"] += 1
        fields, partial, payload = fields_of(rec)
        k = dedup.key(fields)
        if k in first_label:
            rep["duplicates"] += 1
            if first_label[k] != rec["label"]:
                rep["label_conflicts"] += 1
            continue
        first_label[k] = rec["label"]
        rep["written"] += 1
        rep["partial_parse"] += partial
        yield extracted(rec, fields, partial, payload, table, k)


def run(manifest, work, prefilter=None):
    """`prefilter`: the prefilter version of this run (default shrike_core's newest); later stages inherit it."""
    prefilter = prefilter_version(prefilter)
    ing = read_stage(work, "ingest", manifest)
    out = fresh_dir(work, "extract")
    report = {"shrike_core": versions(prefilter), "sources": {}}
    for name in sorted(ing["report"]["sources"]):
        why = refusal(manifest.source(name))
        if why:
            raise records.RecordError(f"ingest output holds source {name}, which is not read: {why}")
        rep = dict.fromkeys(("records", "written", "duplicates", "label_conflicts", "partial_parse"), 0)
        path = out / f"{name}.jsonl.gz"
        with TokenTable(table_path(path), prefilter) as table:
            records.write_jsonl_gz(path, _extract(work / "ingest" / f"{name}.jsonl.gz", rep, table))
        report["sources"][name] = rep | table.stats
    inputs = {"ingest/stage.json": sha256_file(work / "ingest" / "stage.json")}
    return write_stage(work, "extract", manifest, inputs, report)
